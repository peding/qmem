# qmem

A poorly written lib to inspect memory inside QEMU VM without requiring any software in the VM. Can also execute code inside the VM by reading/writing stuff to memory.

Provides features to parse/enumerate kernel structures like processes, handles, pools, etc.

Supports VM running Windows 10/11 (must be 1809 or later). Mainly tested on Windows 10 22H2 and Windows 11 25H2. There is also support for Linux guest but it lacks majority of the features that are available for Windows.

## Examples

### vm arg

All examples takes `vm` argument that specifies which and how to access the VM memory. The argument can be any of the following:
- Guest name
- PID
- shm path
- GDB address (not recommended)

If qemu is executed with q35 (i.e. `-machine q35`), specify environment variable `QMEM_MAP=q35` to tell qmem to use q35 memory layout. This is not necessary if guest name or PID is used to specify the VM to access as it will automatically detect it from qemu command line.

#### Guest name

If you use libvirt to run QEMU, or has `-name guest=<vm-name>` in the QEMU command line, you can specify the name of the VM to access.

#### PID

PID of the QEMU process to access.

#### shm path

Access the memory via shared memory file. To create a shared memory file for a VM, add the following to QEMU command line: `-object memory-backend-file,id=mem,size=4096M,mem-path=/dev/shm/ram,share=on -machine memory-backend=mem`

Change `4096M` to your VM's memory size.

#### GDB address

Use this only if other options cannot be used for some reason.

Access the memory via remote debugging. To mitigate the super slow read/write performance, it caches memory to reduce unnecessary reads/writes. As a side effect, it cannot be used for anything where you need to observe changes in the memory, or executing code inside the VM. The VM is also paused while it is being connected.

To enable remote debugging in QEMU, specify `-s` to listen for port 1234 or `-gdb tcp:127.0.0.1:12345` to specify address/port to listen on.

### How to run examples

Run the examples like `RUST_LOG=trace cargo run --example <example> <vm>`.

Note that you might have to run as `root` if QEMU is executed as another user.

If you run the examples for the first time for a guest kernel version, you will get an error like the following:

```
[WARN  qemu_mem::win::sym] symbol file not found, download using pdb-client: E6426A07C26E66F8EB8594621A7B273B1 ntkrnlmp.pdb
```

The lib requires symbol file for the kernel to be able to parse the kernel structures.
To download the symbol file, run pdb-client like this:

```
cd pdb-client
cargo run --examples client -- E6426A07C26E66F8EB8594621A7B273B1 ntkrnlmp.pdb
```

If done correctly, it will download pdb from Microsoft symbol server and store it in parent folder under `.data/<name>.pdb/<guid>/<name>.pdb`, and generate parsed output as `<name>.conf` under the same folder. The symbol folder that qmem and pdb-client uses to load/store can be changed with `QMEM_DATA_DIR` environment variable.

#### process

List processes.

Example output:

```
ffffe4881e693040: 4, dtb: 1ae000, path: Ok("") alive: true
ffffe4881e71f080: 96, dtb: 3aab1000, path: Ok("Registry") alive: true
ffffe4882187c040: 436, dtb: 30352000, path: Ok("\\Device\\HarddiskVolume3\\Windows\\System32\\smss.exe") alive: true
ffffe488224ba140: 616, dtb: 1f743000, path: Ok("\\Device\\HarddiskVolume3\\Windows\\System32\\csrss.exe") alive: true
ffffe488225890c0: 688, dtb: 14ccf000, path: Ok("\\Device\\HarddiskVolume3\\Windows\\System32\\wininit.exe") alive: true
ffffe48822598080: 696, dtb: 12c4000, path: Ok("\\Device\\HarddiskVolume3\\Windows\\System32\\csrss.exe") alive: true
ffffe488225ef080: 752, dtb: 28659000, path: Ok("\\Device\\HarddiskVolume3\\Windows\\System32\\winlogon.exe") alive: true
```

#### module

List loaded kernel modules.

Example output:

```
ffffe4881e66f570: fffff8078edc0000-fffff8079020f000, path: \SystemRoot\system32\ntoskrnl.exe
ffffe4881e65fb50: fffff80790220000-fffff80790226000, path: \SystemRoot\system32\hal.dll
ffffe4881e65fd00: fffff807202e0000-fffff80720329000, path: \SystemRoot\system32\kdnet.dll
ffffe4881e66fb40: fffff80720270000-fffff807202d6000, path: \SystemRoot\system32\kd_02_8086.dll
ffffe4881e66fd50: fffff80720110000-fffff80720137000, path: \SystemRoot\system32\mcupdate_AuthenticAMD.dll
ffffe4881e653050: fffff807203c0000-fffff807203cc000, path: \SystemRoot\system32\symcryptk.dll
ffffe4881e653260: fffff80720490000-fffff80720561000, path: \SystemRoot\System32\drivers\cng.sys
ffffe4881e662010: fffff80720400000-fffff8072048a000, path: \SystemRoot\System32\drivers\CLFS.SYS
```

#### vad

Enumerate pages and VAD tree of a process.

Example output:

```
user page: 34150000-34151000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 3426f000-34270000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 34271000-34278000 size: 7000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 34279000-3427a000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 3427c000-3427d000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 3427e000-34281000 size: 3000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 2ad74150000-2ad74151000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 2ad742be000-2ad742c2000 size: 4000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 2ad742c6000-2ad742c7000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 2ad7430a000-2ad7431c000 size: 12000, perm: PagePermission { executable: false, writable: false, user: true }
user page: 2ad743c0000-2ad743c1000 size: 1000, perm: PagePermission { executable: false, writable: false, user: true }
vad: ffffe48821043780, range: 34150000-3430e000 size: 1be000, private: false, prot: 00001, type: 2: file: Ok(Some("\\Windows\\SysWOW64\\ntdll.dll")) no_change: false
vad: ffffe4881e683f90, range: 7ffe0000-7ffe1000 size: 1000, private: true, prot: 00001, type: 0: file: Ok(None) no_change: true
vad: ffffe4881e674f90, range: 7ffec000-7ffed000 size: 1000, private: true, prot: 00001, type: 0: file: Ok(None) no_change: true
vad: ffffe488210429c0, range: 2ad74150000-2ad743b9000 size: 269000, private: false, prot: 00001, type: 2: file: Ok(Some("\\Windows\\System32\\ntdll.dll")) no_change: false
vad: ffffe48821042740, range: 2ad743c0000-2ad743f6000 size: 36000, private: false, prot: 00001, type: 2: file: Ok(Some("\\Windows\\System32\\vertdll.dll")) no_change: false
```

#### pool

Enumerate pool addresses.

Example output:

```
ExPoolState:fffff8078fc28040
NumberOfPools:1
PoolNode:fffff8078fc2b980
_SEGMENT_HEAP[0] ffffe4881e200000
- LargeAllocs
- SegContext[0]:ffffe4881e200140
  - UnitShift:c FirstDescriptorIndex:2
  - PageSegment:ffffe4881ee00000
    - [02] RangeFlags:03 UnitOffset:00 UnitSize:75 SubSegment:ffffe4881ee02000-ffffe4881ee77000
        - Tag:73436159 (YaCs)
    - [77] RangeFlags:0f UnitOffset:00 UnitSize:11 SubSegment:ffffe4881ee77000-ffffe4881ee88000
      - VS: Size:ffd0
        -  Free:ffffe4881ee77030 Size:fb0
        - Chunk:ffffe4881ee77fe0 Data:ffffe4881ee78000 Tag:73436159 (YaCs) Size:1060 ChunkBits:0000007f
        - Chunk:ffffe4881ee79040 Data:ffffe4881ee79060 Tag:72775044 (DPwr) Size:b90 ChunkBits:000000dd
        -  Free:ffffe4881ee79bd0 Size:410
        -  Free:ffffe4881ee79fe0 Size:d020
    - [88] RangeFlags:03 UnitOffset:00 UnitSize:75 SubSegment:ffffe4881ee88000-ffffe4881eefd000
        - Tag:72775044 (DPwr)
    - [fd] RangeFlags:02 UnitOffset:00 UnitSize:03 SubSegment:ffffe4881eefd000-ffffe4881ef00000
- SegContext[1]:ffffe4881e200200
  - UnitShift:10 FirstDescriptorIndex:1
_SEGMENT_HEAP[1] ffffe4881e100000
- LargeAllocs
- SegContext[0]:ffffe4881e100140
  - UnitShift:c FirstDescriptorIndex:2
  - PageSegment:ffffe4881e600000
    - [02] RangeFlags:03 UnitOffset:00 UnitSize:51 SubSegment:ffffe4881e602000-ffffe4881e653000
        - Tag:<failed to get>
    - [53] RangeFlags:0f UnitOffset:00 UnitSize:11 SubSegment:ffffe4881e653000-ffffe4881e664000
      - VS: Size:ffd0
        - Chunk:ffffe4881e653030 Data:ffffe4881e653050 Tag:644c6d4d (MmLd) Size:210 ChunkBits:000000af
        - Chunk:ffffe4881e653240 Data:ffffe4881e653260 Tag:644c6d4d (MmLd) Size:220 ChunkBits:000000df
        - Chunk:ffffe4881e653460 Data:ffffe4881e653480 Tag:69536553 (SeSi) Size:30 ChunkBits:000000ff
        -  Free:ffffe4881e653490 Size:20
        - Chunk:ffffe4881e6534b0 Data:ffffe4881e6534d0 Tag:54416656 (VfAT) Size:90 ChunkBits:0000002f
        - Chunk:ffffe4881e653540 Data:ffffe4881e653560 Tag:54416656 (VfAT) Size:a0 ChunkBits:000001df
        - Chunk:ffffe4881e6535e0 Data:ffffe4881e653600 Tag:6c4d6d4d (MmMl) Size:b0 ChunkBits:0000007f
        - Chunk:ffffe4881e653690 Data:ffffe4881e6536b0 Tag:6553694d (MiSe) Size:c0 ChunkBits:0000000f
        - Chunk:ffffe4881e653750 Data:ffffe4881e653770 Tag:6553694d (MiSe) Size:c0 ChunkBits:000000cf
...
```

#### handle

Enumerate kernel handles.

Example output:

```
[0] addr: ffffbf075b27cc80, pid: 4, NextHandleNeedingPool: 1800, TableCode: ffffbf075bab2001
- [0004] ffffbf075b23c010 Object:ffffe4881e693040 GrantedAccess:Ok(01fffff) Pid:0004 TypeIndex:Ok(08) (Ok("Process"))
- [0008] ffffbf075b23c020 Object:ffffe4881e80e280 GrantedAccess:Ok(01fffff) Pid:0004 TypeIndex:Ok(09) (Ok("Thread"))
- [000c] ffffbf075b23c030 Object:ffffe4881e823ee0 GrantedAccess:Ok(01f0001) Pid:0004 TypeIndex:Ok(16) (Ok("Mutant"))
- [0010] ffffbf075b23c040 Object:ffffbf075b21f300 GrantedAccess:Ok(0000004) Pid:0004 TypeIndex:Ok(03) (Ok("Directory"))
- [0014] ffffbf075b23c050 Object:ffffbf075b2bf330 GrantedAccess:Ok(00f000f) Pid:0004 TypeIndex:Ok(03) (Ok("Directory"))
- [0018] ffffbf075b23c060 Object:ffffe4881e68ddd0 GrantedAccess:Ok(01f0003) Pid:0004 TypeIndex:Ok(0a) (Ok("Partition"))
- [001c] ffffbf075b23c070 Object:ffffbf075b2d5970 GrantedAccess:Ok(00f000f) Pid:0004 TypeIndex:Ok(03) (Ok("Directory"))
- [0020] ffffbf075b23c080 Object:ffffbf075b2d5c30 GrantedAccess:Ok(00f000f) Pid:0004 TypeIndex:Ok(03) (Ok("Directory"))
- [0024] ffffbf075b23c090 Object:ffffe4881e694410 GrantedAccess:Ok(01f0003) Pid:0004 TypeIndex:Ok(15) (Ok("Event"))
- [0028] ffffbf075b23c0a0 Object:ffffe4881e823e30 GrantedAccess:Ok(01f0003) Pid:0004 TypeIndex:Ok(15) (Ok("Event"))
- [002c] ffffbf075b23c0b0 Object:ffffe4881e76bc30 GrantedAccess:Ok(01f0003) Pid:0004 TypeIndex:Ok(15) (Ok("Event"))
- [0030] ffffbf075b23c0c0 Object:ffffe4881e802f00 GrantedAccess:Ok(01f0003) Pid:0004 TypeIndex:Ok(15) (Ok("Event"))
...
```

#### callback

Enumerate callbacks registered with:
- `ObRegisterCallbacks`
- `PsSetCreateProcessNotifyRoutine`
- `PsSetCreateThreadNotifyRoutine`

```
&PsProcessType: fffff8078fd85a98
PsProcessType: ffffe4881e6988a0
0: pre_operation: fffff80723124800 (UCPD.sys + 4800)
1: pre_operation: fffff80721ed4160 (WdFilter.sys + 34160)

&PsThreadType: fffff8078fd85ac0
PsThreadType: ffffe4881e6a6600
0: pre_operation: fffff80723124800 (UCPD.sys + 4800)

PspCreateProcessNotifyRoutine: fffff8078fcc4d40
0: ffffe4881e9ffe80 fffff807204b07f0 (cng.sys:BCryptGetFipsAlgorithmMode + 1030)
1: ffffe48821103730 fffff80721eedfa0 (WdFilter.sys + 4dfa0)
2: ffffe48821103eb0 fffff807207a6e00 (ksecdd.sys:FreeContextBuffer + 20)
3: ffffe48821103c10 fffff807209a0420 (dxgkrnl.sys:DpiGetDxgAdapter + 9790)
4: ffffe48821103af0 fffff807226cc040 (tcpip.sys + fc040)
5: ffffe48821420f90 fffff80722c60710 (iorate.sys + 10710)
6: ffffe48821420ae0 fffff80720f21e20 (CI.dll:I_PEProcessNotify)
7: ffffe48821420630 fffff807231257b0 (UCPD.sys + 57b0)
8: ffffe48822605e70 fffff807248c1660 (appid.sys + 21660)
9: ffffe48822604b20 fffff807251a0d00 (peauth.sys + 40d00)

PspCreateThreadNotifyRoutine: fffff8078fcc4f40
0: ffffe488211033d0 fffff80721ecde00 (WdFilter.sys + 2de00, RundownProtect:20 Context:0)
1: ffffe48821103760 fffff80721eec660 (WdFilter.sys + 4c660, RundownProtect:20 Context:1)
```

#### clipboard

Parses some stuff in win32k to extract clipboard data. Images found in clipboard will be exported to `/tmp/mem-clip`.

The code does not parse clipboard format (because it is stored in different location that is too painful to find), meaning that it may print some non-sense data.

Due to how clipboard works in Windows, it may have to be pasted somewhere (e.g. into notepad) inside the VM before it can be extracted.

Add `brute` to the command line to find clipboard data by scanning for clipboard pool tag `Uscb`.

#### dse

Enable/disable DSE. Not PatchGuard friendly so restore the value ASAP to avoid crash.

#### sym

Translates from memory address to symbol name if found.

Example output:

```
fffff8078edc1000: Some(AddressSymbol { module_name: Some("ntoskrnl.exe"), section_name: Some([2e, 72, 64, 61, 74, 61, 0, 0]), symbol_name: Some("KiOpOneByteTable"), offset: 0 })
fffff8078edc1000: ntoskrnl.exe:KiOpOneByteTable
fffff8078edc1000: ntoskrnl.exe:KiOpOneByteTable (exact)
```

#### alloc

allocates memory in the kernel memory pool by calling `ExAllocatePool2` in the kernel.

Note: the allocated pool does not get freed and will leak.

#### spawn

Spawn a process inside VM by injecting code into kernel, which in turn injects code into target process that will call `CreateProcessW`.

#### file

Copy single file between host and guest, or between two guests. Executes code in the kernel to read/write to disk.

The file that is being transferred is read to the memory at once so do not use to transfer large files.

#### viewer

Low effort buggy memory viewer.

- `g`: goto address
- `[0-9a-f]`: write byte to selected address
- `p`: switch page table (dtb)
- `s`: jump to symbol

#### linux

The one and only example for Linux. Lists processes.

Unlike Windows examples, this requires path to ISF (Intermediate Symbol File) as argument additionally to the `vm` arg. For details how to obtain it, follow the instructions by Volatility: [Procedure to create symbol tables for Linux](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html#procedure-to-create-symbol-tables-for-linux)

Example output:

```
ffff8a2500840000, mm: ffff8a25090e2400, pgd: ffff8a2501759000 (dtb:        101759000), pid: Ok(1), comm: systemd
ffff8a25008430c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(2), comm: kthreadd
ffff8a2500858000, mm:                0, pgd:                0 (dtb:                0), pid: Ok(3), comm: pool_workqueue_
ffff8a250085b0c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(4), comm: kworker/R-rcu_g
ffff8a2500860000, mm:                0, pgd:                0 (dtb:                0), pid: Ok(5), comm: kworker/R-sync_
ffff8a25008630c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(6), comm: kworker/R-kvfre
ffff8a2500868000, mm:                0, pgd:                0 (dtb:                0), pid: Ok(7), comm: kworker/R-slub_
ffff8a250086b0c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(8), comm: kworker/R-netns
ffff8a2500870000, mm:                0, pgd:                0 (dtb:                0), pid: Ok(10), comm: kworker/0:0H
ffff8a250087b0c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(12), comm: kworker/u16:0
ffff8a25008830c0, mm:                0, pgd:                0 (dtb:                0), pid: Ok(13), comm: kworker/R-mm_pe
...
```

## Warning

### BSOD

The code execution stuff is implemented without taking PatchGuard into account and may result in BSOD if you are unlucky or run it for too long time.

As long as you are using this for reading only it should be safe, probably.

### Future plan

This project was made just for learning purpose and is now being released to get rid of this shit, i.e. there is no plan for updates. So it is highly not recommended to be used for anything important.

You should consider using other solution instead, which is more active/stable/better/professional/sophisticated:

- https://github.com/memflow/memflow
- https://github.com/ufrisk/pcileech
