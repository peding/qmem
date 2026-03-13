use std::{fs::{self, ReadDir}, path::PathBuf, str::FromStr};

use log::info;

use crate::{helper::ram::RamWrapper, mem::{mapping::MappingList, ram::{cache::CacheRam, gdb::GdbRam, procfs::ProcFsRam, shm::ShmRam}}};


#[derive(Debug)]
pub struct QemuProcess {
    pub pid: u32,
    pub vm_name: Option<String>,
    pub mem_path: Option<String>,
    pub exe_path: PathBuf,
    pub gdb_addr: Option<String>,
    pub args: Vec<String>,
}

impl QemuProcess {
    pub fn find_vm(vm_str: &str, map_list: MappingList) -> Result<(RamWrapper, Option<Self>), std::io::Error> {
        if let Ok(pid) = vm_str.parse() {
            info!("loading qemu pid: {pid}");
            let process = Self::get_pid(pid)?;
            let ram = Self::from_process(&process, map_list)?;
            Ok((ram, Some(process)))
        } else if vm_str.starts_with("./") || vm_str.starts_with("../") || vm_str.starts_with("/") {
            info!("loading shm path: {vm_str}");
            Ok((
                RamWrapper::Shm(
                    ShmRam::from_path(vm_str, map_list)?
                ),
                None
            ))
        } else if vm_str.contains(':') {
            info!("loading gdb address: {vm_str}");
            Ok((
                RamWrapper::Gdb(
                    CacheRam::from_ram(GdbRam::from_addr(vm_str)?)
                ),
                None
            ))
        } else {
            info!("loading qemu guest name: {vm_str}");
            let process = Self::get_process(vm_str)?;
            let ram = Self::from_process(&process, map_list)?;
            Ok((ram, Some(process)))
        }
    }

    pub fn from_process(process: &Self, map_list: MappingList) -> Result<RamWrapper, std::io::Error> {    
        Ok(
            if let Some(mem_path) = &process.mem_path {
                RamWrapper::Shm(
                    ShmRam::from_path(mem_path, map_list)?
                )
            } else {
                RamWrapper::ProcFs(
                    ProcFsRam::from_process(process.pid, map_list)?
                )
            }
        )
    }

    pub fn get_process(vm_name: &str) -> Result<Self, std::io::Error> {
        let process = QemuProcessIterator::get()?
            .find(|p|
                p.vm_name.as_ref().map(|name| {
                    name == vm_name
                }).unwrap_or(false)
            )
            .ok_or(std::io::ErrorKind::NotFound)?;
        Ok(process)
    }

    pub fn get_pid(pid: u32) -> Result<Self, std::io::Error> {
        let process = QemuProcessIterator::get()?
            .find(|p| p.pid == pid)
            .ok_or(std::io::ErrorKind::NotFound)?;
        Ok(process)
    }
}

pub struct QemuProcessIterator {
    entries: ReadDir,
}

impl QemuProcessIterator {
    pub fn get() -> Result<Self, std::io::Error> {
        Ok(Self {
            entries: fs::read_dir("/proc")?
        })
    }
}

impl Iterator for QemuProcessIterator {
    type Item = QemuProcess;

    fn next(&mut self) -> Option<Self::Item> {
        while let Ok(entry) = self.entries.next()? {
            let name = entry.file_name();
            let Some(Ok(pid)) = name.to_str().map(|s| s.parse()) else {
                continue;
            };

            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            
            let cmd_path = entry.path().join("cmdline");
            let Ok(cmdline) = fs::read_to_string(cmd_path) else { continue };
            let mut cmdline = cmdline.split('\0');
            let Some(Ok(exe_path)) = &cmdline.next().map(PathBuf::from_str) else { continue };
            
            if exe_path.file_name().unwrap_or_default() != "qemu-system-x86_64" {
                continue;
            }
            
            let mut vm_name = None;
            let mut mem_path = None;
            let mut gdb_addr = None;
            
            let args = cmdline.map(String::from).collect::<Vec<String>>();
            for flag in &args {
                if flag == "-s" {
                    gdb_addr = Some("127.0.0.1:1234".to_string());
                }
            }
            for flag_arg in args.windows(2) {
                if let [flag, arg] = flag_arg {
                    match flag.as_str() {
                        "-name" => {
                            vm_name = arg.split(',').find(|s| s.starts_with("guest=")).map(|s| s["guest=".len()..].to_string());
                        },
                        "-object" => {
                            let mut args = arg.split(',');
                            if let Some(obj_type) = args.next() && obj_type == "memory-backend-file" {
                                mem_path = args.find(|s| s.starts_with("mem-path=")).map(|s| s["mem-path=".len()..].to_string());
                            }
                        },
                        "-gdb" => {
                            gdb_addr = arg.strip_prefix("tcp:").map(str::to_string);
                        },
                        _ => (),
                    }
                }
            }

            return Some(Self::Item {
                pid,
                vm_name,
                mem_path,
                exe_path: exe_path.clone(),
                gdb_addr,
                args,
            });
        }

        None
    }
}