
use std::{io::Write, mem::MaybeUninit, ops::Deref};

use libc::{getchar, ioctl, tcgetattr, tcsetattr, winsize, ECHO, ICANON, TCSANOW, TIOCGWINSZ};
use qmem::{helper::qemu::QemuProcess, mem::{addr::PhysAddr, error::MemError, page::mmu::Mmu, ram::{RamReader, RamWriter}}, win::{kernel::WindowsKernel, sym::lookup::AddressLookup}};


#[derive(Debug)]
enum Key {
    Ascii(u8),
    Unknown,
    Up,
    Down,
    Left,
    Right,
    End,
    Keypad5,
    Home,
    Insert,
    Delete,
    PageUp,
    PageDown,
    Enter,
    Backspace,
    Esc,
    F0,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    F13,
    F14,
    F15,
    F16,
    F17,
    F18,
    F19,
    F20,
}

fn get_key() -> Key {
    const ENTER: u8 = b'\n';
    const BACKSPACE: u8 = 0x7f;
    const ESC: u8 = 0x1b;
    const LEFT_BRACKET: u8 = b'[';

    let c = unsafe { getchar() };
    if c < 0 {
        return Key::Unknown;
    }
    match c as u8 {
        ENTER => return Key::Enter,
        BACKSPACE => return Key::Backspace,
        ESC => (),
        c => return Key::Ascii(c),
    }

    let c2 = unsafe { getchar() };
    if c2 < 0 {
        return Key::Unknown;
    }
    match c2 as u8 {
        LEFT_BRACKET => (),
        ESC => return Key::Esc,
        c => return Key::Ascii(c), // alt key pressed
    }

    let c3 = unsafe { getchar() };
    if c3 < 0 {
        return Key::Unknown;
    }
    match c3 as u8 {
        c if (b'1'..=b'9').contains(&c) => (),
        b'A' => return Key::Up,
        b'B' => return Key::Down,
        b'C' => return Key::Right,
        b'D' => return Key::Left,
        b'F' => return Key::End,
        b'G' => return Key::Keypad5,
        b'H' => return Key::Home,
        _ => return Key::Unknown,
    }

    let c4 = unsafe { getchar() };
    if c4 < 0 {
        return Key::Unknown;
    }
    match (c3 as u8, c4 as u8) {
        (b'1', b'~') => return Key::Home,
        (b'2', b'~') => return Key::Insert,
        (b'3', b'~') => return Key::Delete,
        (b'4', b'~') => return Key::End,
        (b'5', b'~') => return Key::PageUp,
        (b'6', b'~') => return Key::PageDown,
        (b'7', b'~') => return Key::Home,
        (b'8', b'~') => return Key::End,
        (b'1', b'P') => return Key::F1,
        (b'1', b'Q') => return Key::F2,
        (b'1', b'R') => return Key::F3,
        (b'1', b'S') => return Key::F4,
        (b'1', c) if c.is_ascii_digit() => (),
        (b'2', c) if c.is_ascii_digit() => (),
        (b'3', c) if (b'0'..=b'5').contains(&c) => (),
        _ => return Key::Unknown,
    }

    let c5 = unsafe { getchar() };
    if c5 < 0 {
        return Key::Unknown;
    }
    match (c3 as u8, c4 as u8, c5 as u8) {
        (b'1', b'0', b'~') => Key::F0,
        (b'1', b'1', b'~') => Key::F1,
        (b'1', b'2', b'~') => Key::F2,
        (b'1', b'3', b'~') => Key::F3,
        (b'1', b'4', b'~') => Key::F4,
        (b'1', b'5', b'~') => Key::F5,
        (b'1', b'7', b'~') => Key::F6,
        (b'1', b'8', b'~') => Key::F7,
        (b'1', b'9', b'~') => Key::F8,
        (b'2', b'0', b'~') => Key::F9,
        (b'2', b'1', b'~') => Key::F10,
        (b'2', b'3', b'~') => Key::F11,
        (b'2', b'4', b'~') => Key::F12,
        (b'2', b'5', b'~') => Key::F13,
        (b'2', b'6', b'~') => Key::F14,
        (b'2', b'8', b'~') => Key::F15,
        (b'2', b'9', b'~') => Key::F16,
        (b'3', b'1', b'~') => Key::F17,
        (b'3', b'2', b'~') => Key::F18,
        (b'3', b'3', b'~') => Key::F19,
        (b'3', b'4', b'~') => Key::F20,
        _ => Key::Unknown,
    }
}

struct RamViewer<'k, 'r, R: RamReader + RamWriter> {
    kernel: Option<&'k WindowsKernel>,
    mmu: Mmu<'r, R>,
    addr: u64,
    kernel_dtb: PhysAddr,
    phys_mode: bool,
    window_size: (u16, u16),
    addr_lookup: AddressLookup,
}

impl<'k, 'r, R: RamReader + RamWriter> RamViewer<'k, 'r, R> {
    pub fn new(kernel: &'k WindowsKernel, mmu: Mmu<'r, R>) -> Self {
        Self {
            kernel: Some(kernel),
            addr: kernel.pe.addr,
            kernel_dtb: mmu.dtb,
            phys_mode: false,
            window_size: Self::get_window_size(),
            addr_lookup: AddressLookup::from_kernel_modules(&mmu, kernel),
            mmu,
        }
    }

    pub fn from_ram(ram: &'r R) -> Self {
        let mmu = Mmu::new(ram, 0);
        Self {
            kernel: None,
            addr: 0,
            kernel_dtb: 0,
            phys_mode: true,
            window_size: Self::get_window_size(),
            addr_lookup: Default::default(),
            mmu,
        }
    }

    pub fn hexdump(&self) {
        println!("\x1b[2J");
        println!("{}  \x1b[1m00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  0123456789ABCDEF\x1b[22m", " ".repeat(16), );

        let aligned_addr = self.addr & !0xf;

        for addr in (aligned_addr..aligned_addr.saturating_add(16 * (self.window_size.1 - 2) as u64)).step_by(16) {
            let bytes = if self.phys_mode {
                self.mmu.ram.get_bytes(addr, 16)
            } else {
                self.mmu.get_bytes(addr, 16)
            };
            let hex_str = bytes.as_ref().map(|bytes| {
                    bytes[0..8].iter()
                        .enumerate()
                        .map(|(i, b)| {
                            if aligned_addr == addr & !0xf && self.addr & 0xf == i as u64 {
                                format!("\x1b[31m{b:02x}\x1b[0m")
                            } else {
                                format!("{b:02x}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ") + "  " +
                    &bytes[8..16].iter().
                        enumerate()
                        .map(|(i, b)| {
                            if aligned_addr == addr & !0xf && self.addr & 0xf == 8 + i as u64 {
                                format!("\x1b[31m{b:02x}\x1b[0m")
                            } else {
                                format!("{b:02x}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")

                })
                .unwrap_or_else(|_| "?? ?? ?? ?? ?? ?? ?? ??  ?? ?? ?? ?? ?? ?? ?? ??".to_string());
            let ascii_str = bytes.map(|bytes| {
                    let sanitized = bytes.iter()
                        .map(|b| if (0x20..0x7f).contains(b) { *b } else { b'.' })
                        .collect::<Vec<_>>();
                    String::from_utf8_lossy(&sanitized)
                        .into_owned()
                })
                .unwrap_or_else(|_| "?".repeat(16));

            println!("{addr:016x}: {hex_str}  {ascii_str}");
        }

        if !self.phys_mode {
            print!("{}", self.addr_lookup.find(self.addr).map(|s| s.to_string()).unwrap_or_default());
        }

        let _ = std::io::stdout().flush();
    }

    pub fn move_addr(&mut self, offset: i64) {
        self.addr = self.addr.saturating_add_signed(offset);
    }

    pub fn scroll_page(&mut self, up: bool) {
        self.move_addr((self.window_size.1 - 1) as i64 * if up { -16 } else { 16 });
    }

    pub fn goto_addr(&mut self) -> Result<(), std::io::Error> {
        let mut input = String::new();
        loop {
            print!("\x1b[2K\rgoto: {input}");
            std::io::stdout().flush()?;
            
            match get_key() {
                Key::Enter => break,
                Key::Backspace => {
                    input.pop();
                },
                Key::Ascii(c) => {
                    input.push(c as char);
                },
                _ => (),
            }
        }

        if let Ok(addr) = u64::from_str_radix(&input, 16) {
            self.addr = addr;
        }

        Ok(())
    }

    pub fn goto_symbol(&mut self) -> Result<(), std::io::Error> {
        let symbol_list = self.addr_lookup.modules.iter()
            .flat_map(|module| {
                module.sections.iter()
                    .map(|section| (module.name.as_deref(), section))
            })
            .flat_map(|(module_name, section)| {
                section.addr_map.iter()
                    .map(move |(addr, symbol_name)| (module_name, *addr, symbol_name.deref()))
            })
            .map(|(module_name, addr, symbol_name)| {
                (addr, format!("{}:{symbol_name}", module_name.unwrap_or("???")))
            })
            .collect::<Vec<_>>();

        fn search_symbol<'a>(symbol_list: &'a [(u64, String)], search: &str) -> Vec<&'a (u64, String)> {
            let search = search.to_lowercase();
            symbol_list.iter()
                .filter(|sym| sym.1.to_lowercase().contains(&search))
                .collect()
        }

        let mut input = String::new();
        let mut selected = match symbol_list.binary_search_by_key(&self.addr, |(addr, _)| *addr) {
            Ok(i) => i,
            Err(i) if i != 0 => i - 1,
            Err(_) => 0,
        };
        let mut symbol_list_filtered = symbol_list.iter().collect::<Vec<_>>();
        loop {
            println!("\x1b[2J");

            let range = selected.min(symbol_list_filtered.len().saturating_sub(1))..(selected + self.window_size.1 as usize - 1).min(symbol_list_filtered.len());
            let pad_len = self.window_size.1 as usize - 1 - range.len();
            for (i, (addr, s)) in symbol_list_filtered[range].iter().enumerate() {
                if i == 0 {
                    println!("\x1b[31m{addr:016x}: {s}\x1b[0m");
                } else {
                    println!("{addr:016x}: {s}");
                }
            }

            for _ in 0..pad_len {
                println!();
            }

            print!("search: {input}");
            std::io::stdout().flush()?;

            match get_key() {
                Key::Up => selected = selected.saturating_sub(1),
                Key::Down => selected = (selected + 1).min(symbol_list_filtered.len() - 1),
                Key::Esc => break,
                Key::Enter => {
                    self.addr = symbol_list_filtered[selected].0;
                    break;
                },
                Key::Backspace => {
                    input.pop();
                    symbol_list_filtered = search_symbol(&symbol_list, &input);
                    selected = 0;
                }
                Key::Ascii(c) => {
                    input.push(c as char);
                    symbol_list_filtered = search_symbol(&symbol_list, &input);
                    selected = 0;
                }
                _ => (),
            }
        }

        Ok(())
    }

    pub fn edit_byte(&mut self, high_nibble: u8) -> Result<bool, MemError> {
        print!("\x1b[2K\redit byte: {high_nibble:X}");
        std::io::stdout().flush()?;

        let low_nibble = match get_key() {
            Key::Ascii(c) if c.is_ascii_hexdigit() =>
                u8::from_str_radix(&format!("{}", c as char), 16).expect("always hex"),
            _ => return Ok(false),
        };

        let byte = (high_nibble << 4) | low_nibble;
        if self.phys_mode {
            self.mmu.ram.set_u8(self.addr, byte)?;
        } else {
            self.mmu.set_u8(self.addr, byte)?;
        };

        Ok(true)
    }

    pub fn context_switch(&mut self) -> Result<(), std::io::Error> {
        let mmu = self.mmu.context_switch(self.kernel_dtb);

        let mut process_list = Vec::new();
        process_list.push((None, "<physical memory>".to_string()));
        process_list.push((None, "<enter dtb manually>".to_string()));


        if let Some(kernel) = self.kernel {
            for process in kernel.get_processes(&mmu) {
                let Ok(pid) = process.get_pid(&mmu) else { continue };
                let Ok(path) = process.get_path(&mmu) else { continue };
                let Ok(dtb) = process.get_dtb(&mmu) else { continue };

                let s = format!("pid: {pid:04x}, dtb: {dtb:016x}, path: {path}");
                process_list.push((Some(dtb), s));
            }
        }

        let mut selected = 0;
        loop {
            println!("\x1b[2J");

            let range = selected.min(process_list.len() - 1)..(selected + self.window_size.1 as usize - 1).min(process_list.len());
            let pad_len = self.window_size.1 as usize - 1 - range.len();
            for (i, (_, s)) in process_list[range].iter().enumerate() {
                if i == 0 {
                    println!("\x1b[31m{s}\x1b[0m");
                } else {
                    println!("{s}");
                }
            }
            
            for _ in 0..pad_len {
                println!();
            }

            match get_key() {
                Key::Up => selected = selected.saturating_sub(1),
                Key::Down => selected = (selected + 1).min(process_list.len() - 1),
                Key::Ascii(b'q') => break,
                Key::Enter => {
                    if let Some(dtb) = process_list[selected].0 {
                        self.phys_mode = false;
                        self.mmu.dtb = dtb;
                    } else if selected == 0 {
                        self.phys_mode = true;
                    } else {
                        self.set_dtb()?;
                    }
                    break;
                },
                _ => (),
            }
        }

        Ok(())
    }

    pub fn set_dtb(&mut self) -> Result<(), std::io::Error> {
        let mut input = String::new();
        loop {
            print!("\x1b[2K\renter dtb: {input}");
            std::io::stdout().flush()?;
            
            match get_key() {
                Key::Enter => break,
                Key::Backspace => {
                    input.pop();
                },
                Key::Ascii(c) => {
                    input.push(c as char);
                },
                _ => (),
            }
        }

        if let Ok(addr) = u64::from_str_radix(&input, 16) {
            self.phys_mode = false;
            self.mmu.dtb = addr;
        }

        Ok(())
    }

    pub fn get_window_size() -> (u16, u16) {
        let size: winsize = {
            let mut size = MaybeUninit::uninit();
            unsafe { ioctl(0, TIOCGWINSZ, size.as_mut_ptr()) };
            unsafe { size.assume_init() }
        };

        (size.ws_col, size.ws_row)
    }

    pub fn start(&mut self) -> Result<(), std::io::Error> {
        loop {
            println!();
            self.hexdump();

            match get_key() {
                Key::Up => self.move_addr(-16),
                Key::Down => self.move_addr(16),
                Key::Left => self.move_addr(-1),
                Key::Right => self.move_addr(1),
                Key::PageUp => self.scroll_page(true),
                Key::PageDown => self.scroll_page(false),
                Key::Ascii(c) if c.is_ascii_hexdigit() => {
                    if self.edit_byte(u8::from_str_radix(&format!("{}", c as char), 16).expect("always hex")) == Ok(true) {
                        self.move_addr(1);
                    }
                }
                Key::Ascii(b'g') => self.goto_addr()?,
                Key::Ascii(b'p') => self.context_switch()?,
                Key::Ascii(b's') => self.goto_symbol()?,
                Key::Ascii(b'q') => break Ok(()),
                _ => (),
            };
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: {} <vm>", args[0]);
    }

    let ram = match QemuProcess::find_vm(&args[1], Default::default()) {
        Ok((ram, _)) => ram,
        Err(err) => {
            eprintln!("error: failed to find vm: {err}");
            std::process::exit(1);
        }
    };

    let mut mode = {
        let mut mode = MaybeUninit::uninit();
        unsafe { tcgetattr(0, mode.as_mut_ptr()) };
        unsafe { mode.assume_init() }
    };
    mode.c_lflag &= !(ECHO | ICANON);
    unsafe { tcsetattr(0, TCSANOW, &mode) };

    if let Ok((kernel, mmu)) = WindowsKernel::from_scan(&ram) {
        let mut viewer = RamViewer::new(&kernel, mmu);
        viewer.start()?;
    } else {
        let mut viewer = RamViewer::from_ram(&ram);
        viewer.start()?;
    }

    println!();

    Ok(())
}