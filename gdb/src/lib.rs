use std::{collections::HashMap, io::{Read, Write}, net::{TcpStream, ToSocketAddrs}, time::Duration};


const REGISTER_NAMES: [&str; 17] =
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"];

trait ByteRead {
    fn read_u8(&mut self) -> std::io::Result<u8>;
    fn read_until(&mut self, byte: u8) -> std::io::Result<Vec<u8>>;
}

pub enum Breakpoint {
    Software,
    Hardware,
}

#[derive(Debug)]
pub struct Gdb {
    stream: TcpStream,
    registers: HashMap<&'static str, u64>,
    pub thread_id: String,
    packet_size: usize,
}

impl<T: Read> ByteRead for T {
    fn read_u8(&mut self) -> std::io::Result<u8> {
        let mut buf = [0];
        self.read_exact(&mut buf)?;
        Ok(u8::from_le_bytes(buf))
    }

    fn read_until(&mut self, byte: u8) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        while let c = self.read_u8()? && c != byte {
            buf.push(c);
        }
        Ok(buf)
    }
}

impl Gdb {
    pub fn connect<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        let mut gdb = Self {
            stream,
            registers: HashMap::new(),
            thread_id: "p1.-1".to_string(),
            packet_size: 128,
        };
        
        gdb.stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        match gdb.recv_command() {
            Ok(_) => (),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(err) => return Err(err),
        }
        gdb.stream.set_read_timeout(None)?;

        let reply = gdb.command("qSupported:multiprocess+;swbreak+;hwbreak+;qRelocInsn+;fork-events+;vfork-events+;exec-events+;vContSupported+;QThreadEvents+;QThreadOptions+;no-resumed+;memory-tagging+;xmlRegisters=i386;error-message+")?;
        for feature in reply.split(";") {
            if let Some(packet_size) = feature.strip_prefix("PacketSize=") {
                gdb.packet_size = usize::from_str_radix(packet_size, 16).unwrap_or(128);
            }
        }

        Ok(gdb)
    }

    pub fn command(&mut self, cmd: &str) -> std::io::Result<String> {
        self.send_command(cmd)?;
        self.recv_command()
    }

    pub fn send_command(&mut self, cmd: &str) -> std::io::Result<()> {
        let checksum = cmd.as_bytes().iter().fold(0u8, |a, b| a.wrapping_add(*b));
        let cmd = format!("${cmd}#{checksum:02x}");
        //println!("sending: {cmd}");
        self.stream.write_all(cmd.as_bytes())?;

        match self.stream.read_u8()? {
            b'+' => Ok(()),
            b'-' => Err(std::io::ErrorKind::InvalidData.into()),
            _ => Err(std::io::Error::other("unknown response")),
        }
    }

    pub fn send_raw(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(data)
    }

    pub fn recv_command(&mut self) -> std::io::Result<String> {
        if self.stream.read_u8()? != b'$' {
            return Err(std::io::Error::other("expected '$'"));
        }

        let reply = self.stream.read_until(b'#')?;
        let reply = String::from_utf8(reply).map_err(|_| std::io::ErrorKind::InvalidInput)?;
        //println!("received: {}", reply);

        let mut checksum = [0; 2];
        self.stream.read_exact(&mut checksum)?;
        // TODO: verify checksum

        self.stream.write_all(b"+")?;

        Ok(reply)
    }

    pub fn update_registers(&mut self) -> std::io::Result<()> {
        let regs = self.command("g")?;

        for (hex, reg) in regs
                .chars()
                .collect::<Vec<_>>()
                .chunks_exact(16)
                .map(|c| c.iter().collect::<String>())
                .zip(REGISTER_NAMES)
        {
            let value = u64::from_str_radix(&hex, 16)
                .map(|v| v.swap_bytes())
                .map_err(|_| std::io::ErrorKind::InvalidData)?;
            self.registers.insert(reg, value);
        }

        Ok(())
    }

    pub fn get_register(&mut self, register: &str) -> std::io::Result<u64> {
        let value = self.registers.get(register).ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(*value)
    }

    pub fn set_register(&mut self, register: &str, value: u64) -> std::io::Result<()> {
        let reg = REGISTER_NAMES.iter()
            .position(|&r| r == register)
            .ok_or(std::io::ErrorKind::InvalidInput)?;

        self.command(&format!("P{reg:x}={:016x}", value.swap_bytes()))?;

        Ok(())
    }

    pub fn get_memory(&mut self, mut addr: u64, size: u64) -> std::io::Result<Vec<u8>> {
        let mut data = Vec::with_capacity(size as usize);
        let mut bytes_left = size;

        while bytes_left > 0 {
            let buf_size = bytes_left.min((self.packet_size / 2) as u64);
            let reply = self.command(&format!("m{addr:x},{buf_size:x}"))?;

            data.append(
                &mut (0..reply.len())
                    .step_by(2)
                    .map(|i|
                        reply.get(i..i + 2)
                            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    ).collect::<Option<Vec<_>>>()
                    .ok_or(std::io::ErrorKind::InvalidData)?
            );

            addr += buf_size;
            bytes_left -= buf_size;
        }
        assert_eq!(data.len(), size as usize);

        Ok(data)
    }

    pub fn set_memory(&mut self, mut addr: u64, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            let cmd_base_len = format!("M{addr:x},{:x}:", (self.packet_size / 2).min(data.len())).len() + 4; // +4 for '$...#XX'
            let buf_size = data.len().min((self.packet_size - cmd_base_len) / 2);

            let hex = data[..buf_size].iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("");
            let cmd = format!("M{addr:x},{buf_size:x}:{hex}");
            self.command(&cmd)?;
            
            addr += buf_size as u64;
            data = &data[buf_size..];
        }

        Ok(())
    }

    pub fn add_break(&mut self, addr: u64, break_type: Breakpoint) -> std::io::Result<()> {
        match break_type {
            Breakpoint::Software => {
                let _ = self.command(&format!("Z0,{addr:x},1"))?;
            },
            Breakpoint::Hardware => {
                let _ = self.command(&format!("Z1,{addr:x},1"))?;
            },
        }
        Ok(())
    }

    pub fn remove_break(&mut self, addr: u64, break_type: Breakpoint) -> std::io::Result<()> {
        match break_type {
            Breakpoint::Software => {
                let _ = self.command(&format!("z0,{addr:x},1"))?;
            },
            Breakpoint::Hardware => {
                let _ = self.command(&format!("z1,{addr:x},1"))?;
            },
        }
        Ok(())
    }

    fn parse_stop_reason(stop_reason: &str) -> std::io::Result<String> {
        stop_reason.rsplit(':')
            .next()
            .ok_or(std::io::ErrorKind::InvalidInput.into())
            .map(|s| s.replace(';', ""))
    }

    pub fn debug_continue(&mut self, all_thread: bool) -> std::io::Result<()> {
        let stop_reason = self.command(&format!("vCont;c:{}", if all_thread { "p1.-1" } else { &self.thread_id }))?;
        self.thread_id = Self::parse_stop_reason(&stop_reason)?;
        self.update_registers()?;

        Ok(())
    }

    pub fn debug_step_into(&mut self) -> std::io::Result<()> {
        let stop_reason = self.command(&format!("vCont;s:{}", &self.thread_id ))?;
        self.thread_id = Self::parse_stop_reason(&stop_reason)?;
        self.update_registers()?;

        Ok(())
    }
}