use crate::{linux::sym::{SymError, Symbols}, mem::addr::VirtAddr};


pub struct TaskOffsets {
    pub init_task_addr: VirtAddr,
    pub pid_offset: u16,
    pub tasks_offset: u16,
    pub mm_offset: u16,
    pub active_mm_offset: u16,
    pub pgd_offset: u16,
    pub comm_offset: u16,
}

impl TaskOffsets {
    pub fn from_symbols(symbols: &Symbols, kernel_text_addr: VirtAddr) -> Result<Self, SymError> {
        let init_task_addr = symbols.get_symbol_addr(kernel_text_addr, "init_task")?;

        let pid_offset = symbols.get_offset("task_struct", "pid")?.try_into().expect("offset overflow");
        let tasks_offset = symbols.get_offset("task_struct", "tasks")?.try_into().expect("offset overflow");
        let mm_offset = symbols.get_offset("task_struct", "mm")?.try_into().expect("offset overflow");
        let active_mm_offset = symbols.get_offset("task_struct", "active_mm")?.try_into().expect("offset overflow");
        let pgd_offset = symbols.get_child_offset("mm_struct", &["unnamed_field_0", "pgd"])?.try_into().expect("offset overflow");
        let comm_offset = symbols.get_offset("task_struct", "comm")?.try_into().expect("offset overflow");

        Ok(Self {
            init_task_addr,
            pid_offset,
            tasks_offset,
            mm_offset,
            active_mm_offset,
            pgd_offset,
            comm_offset,
        })
    }
}