#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(non_camel_case_types, non_upper_case_globals)]

//! Bounded userspace loader policy for the pinned Linux and Android inputs.
//! Native source reads and staged caller copyout publish Linux results through
//! exact delayed acknowledgement; unsupported operations retire the caller.

#[cfg(not(android_observer))]
use anomalous_veil_protocol::{
    caller_read_operation, completion,
    loader_policy::{self, access_outcome, read_error, record_size, startup_policy},
    source_read::{source_binding, source_report},
};
use anomalous_veil_protocol::{
    complete_operation, completion_action, invocation, native_status, request_operation,
    request_size, source_read,
};
use core::{arch::global_asm, panic::PanicInfo, ptr};

#[cfg(not(android_observer))]
mod loader_entry_files;

global_asm!(include_str!("entry.S"), options(att_syntax));

#[unsafe(no_mangle)]
#[unsafe(link_section = ".data.elf_canary")]
static anomalous_linux_veil_data_canary: u64 = 0x454c_465f_4441_5441;

// The host fills only this dedicated inert binding after independently checking
// the original zero record, preserved policy and canary. Volatile reads below
// observe provisioned data; numeric fields alone convey no source authority.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".data.file_source")]
static anomalous_linux_veil_file_source: [u8; source_read::binding_size] =
    [0; source_read::binding_size];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.file_source_report")]
static mut anomalous_linux_veil_file_source_report: [u8; source_read::report_size] =
    [0; source_read::report_size];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.file_source_buffer")]
static mut anomalous_linux_veil_file_source_buffer: [u8; source_read::source_chunk_limit] =
    [0; source_read::source_chunk_limit];

#[cfg(not(android_observer))]
const stack_limit_scenario: u64 = 21;
#[cfg(not(android_observer))]
const first_exit_scenario: u64 = if cfg!(feature = "loader-echo") {
    31
} else if cfg!(feature = "loader-cat") {
    36
} else {
    stack_limit_scenario
};
#[cfg(not(android_observer))]
const last_scenario: u64 = if cfg!(all(feature = "loader-cat", not(feature = "loader-echo"))) {
    first_exit_scenario + 1
} else {
    first_exit_scenario
};
#[cfg(not(android_observer))]
const source_boundary_witness: u64 = 0x801ff8;

#[repr(C)]
struct call_record {
    operation: u64,
    arguments: [u64; 6],
    status: u64,
    value: u64,
    auxiliary: u64,
}

unsafe extern "C" {
    fn anomalous_linux_veil_call(record: *mut call_record);
    fn anomalous_linux_veil_failure_instruction() -> !;
}

// Keep one gate wrapper in each image. Linux passes a full argument array.
// Android passes the words separately so the compiler can share the stores
// for unused arguments across calls in its single executable page.
#[cfg_attr(android_observer, inline(always))]
#[cfg_attr(not(android_observer), inline(never))]
fn call(operation: u64, arguments: [u64; 6]) -> call_record {
    let [a0, a1, a2, a3, a4, a5] = arguments;
    call_words(operation, a0, a1, a2, a3, a4, a5)
}

#[cfg_attr(android_observer, inline(never))]
#[cfg_attr(not(android_observer), inline(always))]
fn call_words(operation: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> call_record {
    let mut record = call_record {
        operation,
        arguments: [a0, a1, a2, a3, a4, a5],
        status: u64::MAX,
        value: u64::MAX,
        auxiliary: u64::MAX,
    };
    // SAFETY: The assembly stub preserves the callee-saved registers and writes
    // only the result words of this live, private stack record.
    unsafe { anomalous_linux_veil_call(&mut record) };
    record
}

#[cfg(not(android_observer))]
fn startup(role: u64) -> startup_policy {
    let mut bytes = [0; record_size];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: The complete 128-byte prefix is inside this task's
        // admitted initialized RW mapping. Volatile reads witness copied data.
        *byte = unsafe { ptr::read_volatile((0x800000 + index) as *const u8) };
    }
    startup_policy::decode(&bytes, role).expect("invalid userspace policy record")
}

fn request() -> invocation {
    let mut bytes = [0; request_size];
    let result = call(
        request_operation,
        [bytes.as_mut_ptr() as u64, request_size as u64, 0, 0, 0, 0],
    );
    // Both profiles have one failure instruction. Compare each receipt field
    // directly so the one-page Android observer needs no tuple diagnostics.
    assert!(result.status == native_status::ok as u64);
    let request = invocation::decode(&bytes).expect("invalid copied Linux invocation");
    assert!(result.value == request.sequence() && result.auxiliary == request_size as u64);
    request
}

#[cfg(not(android_observer))]
fn return_result(sequence: u64, result: u64) {
    let completed = call(
        complete_operation,
        [
            sequence,
            result,
            completion_action::return_to_caller as u64,
            0,
            0,
            0,
        ],
    );
    // The same veil resumes here only after the caller reaches a fresh syscall
    // boundary. The prior native completion has no staged effect or result data.
    assert_eq!(
        (completed.status, completed.value, completed.auxiliary),
        (native_status::ok as u64, sequence, 0)
    );
}

// Earlier checkpoints stop at an unsupported syscall, never a successful exit.
#[cfg(not(android_observer))]
fn retire(sequence: u64) -> ! {
    retire_with(
        sequence,
        completion {
            result_bits: (-38i64) as u64,
            action: completion_action::retire_caller,
            stage_token: 0,
        },
    )
}

// Fold both fixed proposals into their gate calls inside the eight-page image.
#[inline(always)]
#[cfg(not(android_observer))]
fn retire_with(sequence: u64, proposal: completion) -> ! {
    assert!(proposal.action == completion_action::retire_caller && proposal.stage_token == 0);
    call(
        complete_operation,
        [
            sequence,
            proposal.result_bits,
            proposal.action as u64,
            proposal.stage_token,
            0,
            0,
        ],
    );
    // The controller retires both the veil and the blocked caller.
    panic!("loader retirement returned");
}

#[cfg(not(android_observer))]
fn copy_probes(sequence: u64, source: u64) {
    let mut witness = [0xa5; 24];
    let destination = witness.as_mut_ptr() as u64 + 8;
    // Vary exactly one argument per rejected copy.
    for (field, value, status) in [
        (0, 0, native_status::invalid),
        (0, sequence - 1, native_status::invalid),
        (3, 0, native_status::invalid),
        (4, 1, native_status::invalid),
        (1, u64::MAX, native_status::bad_copy),
        (2, 0x400000, native_status::bad_copy),
    ] {
        let mut arguments = [sequence, source, destination, 1, 0, 0];
        arguments[field] = value;
        loader_entry_files::expect_native_reply(
            caller_read_operation,
            arguments,
            (status as u64, 0, 0),
        );
        for byte in &witness {
            // SAFETY: Volatile access observes the retained private destination
            // after the gate; optimizer assumptions cannot erase this witness.
            assert_eq!(unsafe { ptr::read_volatile(byte) }, 0xa5);
        }
    }
}

#[cfg(not(android_observer))]
fn caller_byte(sequence: u64, address: u64) -> Result<u8, read_error> {
    let mut byte = [0; 1];
    let record = call(
        caller_read_operation,
        [sequence, address, byte.as_mut_ptr() as u64, 1, 0, 0],
    );
    if record.status == native_status::ok as u64 {
        assert_eq!((record.value, record.auxiliary), (1, 0));
        Ok(byte[0])
    } else {
        assert_eq!((record.value, record.auxiliary), (0, 0));
        if record.status == native_status::bad_copy as u64 {
            Err(read_error::inaccessible)
        } else {
            Err(read_error::unsupported)
        }
    }
}

#[cfg(not(android_observer))]
fn file_binding() -> source_binding {
    assert_eq!(
        ptr::addr_of!(anomalous_linux_veil_file_source) as u64,
        0x800000 + source_read::binding_offset as u64
    );
    let mut bytes = [0; source_read::binding_size];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: Exact initialized binding retained in this task's RW mapping.
        *byte = unsafe {
            ptr::read_volatile(
                ptr::addr_of!(anomalous_linux_veil_file_source)
                    .cast::<u8>()
                    .add(index),
            )
        };
    }
    source_binding::decode(&bytes).expect("invalid file source binding")
}

#[cfg(not(android_observer))]
fn source_buffer() -> *mut u8 {
    ptr::addr_of_mut!(anomalous_linux_veil_file_source_buffer).cast()
}

#[cfg(not(android_observer))]
fn fill_source_buffer(value: u8) {
    for index in 0..source_read::source_chunk_limit {
        // SAFETY: This task exclusively owns the exact linker-bounded BSS
        // buffer. No Rust reference or source reader survives a native call.
        unsafe { ptr::write_volatile(source_buffer().add(index), value) };
    }
}

#[cfg(not(android_observer))]
fn check_source_buffer(start: usize, value: u8) {
    assert!(start <= source_read::source_chunk_limit);
    for index in start..source_read::source_chunk_limit {
        // SAFETY: Observe the complete retained BSS suffix after each gate.
        assert_eq!(
            unsafe { ptr::read_volatile(source_buffer().add(index)) },
            value
        );
    }
}

#[cfg(not(android_observer))]
fn set_boundary_witness(value: u8) {
    for index in 0..8 {
        // SAFETY: The admitted native RW region covers two complete pages;
        // linker assertions reserve its final eight bytes outside static data.
        unsafe { ptr::write_volatile((source_boundary_witness + index) as *mut u8, value) };
    }
}

#[cfg(not(android_observer))]
fn check_source_canaries(witness: u8) {
    // SAFETY: This admitted RX entry begins with CLD (0xfc), independently
    // inspected by the host. Witness the actual rejected RX destination too.
    assert_eq!(unsafe { ptr::read_volatile(0x400000 as *const u8) }, 0xfc);
    // SAFETY: Existing initialized canary and explicitly reserved RW tail.
    assert_eq!(
        unsafe { ptr::read_volatile(ptr::addr_of!(anomalous_linux_veil_data_canary)) },
        0x454c_465f_4441_5441
    );
    for index in 0..8 {
        assert_eq!(
            unsafe { ptr::read_volatile((source_boundary_witness + index) as *const u8) },
            witness
        );
    }
}

#[cfg(not(android_observer))]
fn source_probe(arguments: [u64; 6], expected: native_status) {
    loader_entry_files::expect_native_reply(
        source_read::source_read_operation,
        arguments,
        (expected as u64, 0, 0),
    );
    check_source_buffer(0, 0xa5);
    check_source_canaries(0xa5);
}

#[cfg(not(android_observer))]
fn source_probes(sequence: u64, binding: source_binding) {
    assert!(sequence > 1 && binding.length() >= source_read::stream_first_chunk as u64);
    let grant = binding.grant();
    let destination = source_buffer() as u64;
    fill_source_buffer(0xa5);
    set_boundary_witness(0xa5);
    // Build each refusal from a fresh valid read. Offset-overflow and
    // cross-boundary probes also use a longer count.
    for (field, value, count, status) in [
        (0, 0, 1, native_status::invalid),
        (0, sequence - 1, 1, native_status::invalid),
        (1, grant + 1, 1, native_status::denied),
        (4, 0, 1, native_status::invalid),
        (
            4,
            source_read::source_chunk_limit as u64 + 1,
            1,
            native_status::invalid,
        ),
        (2, u64::MAX, 2, native_status::invalid),
        (2, binding.length(), 1, native_status::invalid),
        (3, 0x400000, 1, native_status::bad_copy),
        (3, source_boundary_witness, 16, native_status::bad_copy),
        (5, 1, 1, native_status::invalid),
    ] {
        let mut args = [sequence, grant, 0, destination, count, 0];
        args[field] = value;
        source_probe(args, status);
    }
    fill_source_buffer(0);
    set_boundary_witness(0);
    check_source_buffer(0, 0);
    check_source_canaries(0);
}

#[cfg(not(android_observer))]
fn publish_source_report(length: u64, fnv64: u64, chunks: u64) {
    let bytes = source_report::new(length, fnv64, chunks)
        .expect("invalid consumed source report")
        .encode();
    for (index, byte) in bytes.iter().enumerate() {
        // SAFETY: The first dedicated BSS record belongs exclusively to this
        // task. The supervisor observes it only while this task is suspended.
        unsafe {
            ptr::write_volatile(
                ptr::addr_of_mut!(anomalous_linux_veil_file_source_report)
                    .cast::<u8>()
                    .add(index),
                *byte,
            );
        }
    }
}

#[cfg(not(android_observer))]
fn consume_file_source(sequence: u64) {
    let binding = file_binding();
    assert_eq!(
        ptr::addr_of!(anomalous_linux_veil_file_source_report) as u64,
        0x800000 + source_read::report_offset as u64
    );
    assert_eq!(source_buffer() as u64, 0x8000d0);
    source_probes(sequence, binding);
    let mut offset = 0u64;
    let mut hash = source_read::fnv_offset;
    let mut chunks = 0u64;
    while offset < binding.length() {
        let capacity = if offset == 0 {
            source_read::stream_first_chunk
        } else {
            source_read::source_chunk_limit
        };
        let length = (binding.length() - offset).min(capacity as u64) as usize;
        check_source_buffer(0, 0);
        let record = call(
            source_read::source_read_operation,
            [
                sequence,
                binding.grant(),
                offset,
                source_buffer() as u64,
                length as u64,
                0,
            ],
        );
        assert_eq!(
            (record.status, record.value, record.auxiliary),
            (native_status::ok as u64, length as u64, 0)
        );
        for index in 0..length {
            // SAFETY: Successful exact source copy initialized this retained
            // private buffer; hash only bytes actually observed after the gate.
            hash = source_read::hash_byte(hash, unsafe {
                ptr::read_volatile(source_buffer().add(index))
            });
        }
        check_source_buffer(length, 0);
        check_source_canaries(0);
        offset = offset
            .checked_add(length as u64)
            .expect("source offset exhausted");
        chunks = chunks.checked_add(1).expect("source chunks exhausted");
        publish_source_report(offset, hash, chunks);
        fill_source_buffer(0);
    }
    assert_eq!(offset, binding.length());
    assert_eq!(hash, binding.fnv64());
    assert_eq!(
        Some(chunks),
        source_read::stream_chunk_count(binding.length())
    );
    check_source_buffer(0, 0);
    check_source_canaries(0);
}

// The guest reports a common failure instruction for every invalid
// exchange. Keep one failure path in the single-page observer, too.
#[cfg(android_observer)]
#[inline(always)]
fn android_require(valid: bool) {
    assert!(valid);
}

// All staged Android replies, including negative probes, check the complete
// native receipt. Keep one copy of the gate and comparison for each profile.
#[cfg(android_observer)]
#[inline(always)]
fn android_checked_call(
    operation: u64,
    arguments: [u64; 6],
    status: native_status,
    value: u64,
    auxiliary: u64,
) -> u64 {
    // These native operations use at most four words. Check the tail
    // before sharing the shorter representation, including for refusals.
    let [a0, a1, a2, a3, 0, 0] = arguments else {
        unreachable!()
    };
    android_checked_words(operation, a0, a1, a2, a3, status, (value, auxiliary))
}

#[cfg(android_observer)]
#[inline(never)]
fn android_checked_words(
    operation: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    status: native_status,
    success: (u64, u64),
) -> u64 {
    // Every refusal must leave both receipt words zero.
    let (value, auxiliary) = if status == native_status::ok {
        success
    } else {
        (0, 0)
    };
    let reply = call(operation, [a0, a1, a2, a3, 0, 0]);
    android_require(
        reply.status == status as u64 && reply.value == value && reply.auxiliary == auxiliary,
    );
    reply.value
}

#[cfg(android_observer)]
#[inline(never)]
fn android_complete(sequence: u64, result: u64, token: u64, status: native_status) -> u64 {
    android_complete_with_count(sequence, result, token, status, 0)
}

// Entropy delivery is the one completion that also acknowledges a copy.
#[cfg(android_observer)]
#[inline(never)]
fn android_complete_with_count(
    sequence: u64,
    result: u64,
    token: u64,
    status: native_status,
    copied: u64,
) -> u64 {
    android_checked_call(
        complete_operation,
        [
            sequence,
            result,
            completion_action::return_to_caller as u64,
            token,
            0,
            0,
        ],
        status,
        sequence,
        copied,
    )
}

// All three address stages return the pending ticket on success. Only
// the entropy proposal also acknowledges a byte count. A refusal must
// leave both receipt words zero.
#[cfg(android_observer)]
#[inline(never)]
fn android_address_stage(
    operation: u64,
    sequence: u64,
    address: u64,
    status: native_status,
) -> u64 {
    use anomalous_veil_protocol::{
        caller_fs_stage_operation,
        entropy_stage::{caller_entropy_stage_operation, entropy_bytes, entropy_stage_call},
        exit_word_stage::{caller_exit_word_stage_operation, exit_word_stage_call},
    };
    let (arguments, length) = match operation {
        caller_fs_stage_operation => ([sequence, address, 0, 0, 0, 0], 0),
        caller_exit_word_stage_operation => {
            (exit_word_stage_call::arguments_for(sequence, address), 0)
        }
        caller_entropy_stage_operation => (
            entropy_stage_call::arguments_for(sequence, address),
            entropy_bytes,
        ),
        _ => unreachable!(),
    };
    android_checked_call(operation, arguments, status, sequence, length)
}

#[cfg(android_observer)]
#[inline(never)]
fn android_read(sequence: u64, source: u64, destination: u64, length: u64, status: native_status) {
    android_checked_call(
        anomalous_veil_protocol::caller_read_operation,
        [sequence, source, destination, length, 0, 0],
        status,
        length,
        0,
    );
}

// This is the temporary block built by the pinned x86-64 Bionic linker
// before relocation. Only this userspace profile knows its private layout.
#[cfg(android_observer)]
fn android_thread_pointer(first: invocation, scenario: u64) -> u64 {
    use anomalous_veil_protocol::caller_fs_stage_operation;

    let sequence = first.sequence();
    let base = first.arguments()[1];
    // A mapped program page cannot serve as a writable stack TCB.
    android_address_stage(
        caller_fs_stage_operation,
        sequence,
        0x4000_0000,
        native_status::invalid,
    );
    let mut block = [0u64; 9];
    let length = core::mem::size_of_val(&block) as u64;
    android_read(
        sequence,
        base,
        block.as_mut_ptr() as u64,
        length,
        native_status::ok,
    );
    android_require(block[0] == base && block[1] == 0x6019_d088 && block[8] == 0x6001_5058);
    let token = android_address_stage(caller_fs_stage_operation, sequence, base, native_status::ok);

    // The wrong token must leave the real proposal pending. The exact
    // completion returns here only after the caller's next SYSCALL.
    android_complete(sequence, 0, token + 1, native_status::invalid);
    let acknowledged = android_complete(sequence, 0, token, native_status::ok);
    let second = android_request(2, 39); // getpid
    if scenario >= 2 {
        android_identity(second, acknowledged, token, scenario)
    } else {
        second.sequence()
    }
}

#[cfg(android_observer)]
fn android_identity(getpid: invocation, acknowledged: u64, fs_token: u64, scenario: u64) -> u64 {
    use anomalous_veil_protocol::loader_anonymous_policy::android_thread_storage;
    use anomalous_veil_protocol::loader_tid_policy::android_initial_thread;

    let leader = android_initial_thread::at_getpid(getpid, acknowledged).unwrap();
    // The committed FS token cannot travel with an ordinary scalar reply.
    android_complete(
        getpid.sequence(),
        leader.pid(),
        fs_token,
        native_status::invalid,
    );
    let pid_receipt = android_complete(getpid.sequence(), leader.pid(), 0, native_status::ok);
    let gettid = request();
    let tid = leader.gettid(gettid, pid_receipt).unwrap();
    let tid_receipt = android_complete(gettid.sequence(), tid, 0, native_status::ok);

    let mapping = request();
    let intent = android_thread_storage(mapping, tid_receipt).unwrap();
    if scenario >= 3 {
        android_mapping(intent, tid, scenario)
    } else {
        mapping.sequence()
    }
}

// All four placements reject a changed length, a duplicate stage and a
// completion naming the wrong base. Share the full exchange in one RX page.
#[cfg(android_observer)]
#[inline(never)]
fn android_publish_mapping(
    sequence: u64,
    length: u64,
    wrong_length: u64,
    expected_base: u64,
    wrong_base: u64,
) -> (u64, u64) {
    use anomalous_veil_protocol::anonymous_mapping::{
        anonymous_mapping_call, anonymous_mapping_operation,
    };

    let stage = |length, status, base, bytes| {
        android_checked_call(
            anonymous_mapping_operation,
            anonymous_mapping_call::arguments_for(sequence, length),
            status,
            base,
            bytes,
        )
    };
    stage(wrong_length, native_status::invalid, 0, 0);
    let rounded = length.next_multiple_of(anomalous_veil_protocol::source_mapping::page_size);
    let base = stage(length, native_status::ok, expected_base, rounded);
    stage(length, native_status::invalid, 0, 0);
    android_complete(sequence, wrong_base, sequence, native_status::invalid);
    let receipt = android_complete(sequence, base, sequence, native_status::ok);
    (base, receipt)
}

#[cfg(android_observer)]
fn android_mapping(
    intent: anomalous_veil_protocol::loader_anonymous_policy::anonymous_mapping_intent,
    tid: u64,
    scenario: u64,
) -> u64 {
    use anomalous_veil_protocol::source_mapping::page_size;

    // The Linux two-page length must not reserve this Bionic request.
    const thread_base: u64 = 0x1_0000_0000;
    let (base, receipt) = android_publish_mapping(
        intent.sequence(),
        intent.byte_length(),
        2 * page_size,
        thread_base,
        thread_base + page_size,
    );

    let registration = request();
    let address =
        anomalous_veil_protocol::loader_tid_policy::android_set_tid_address(registration, receipt)
            .unwrap();
    if scenario == 3 {
        return registration.sequence();
    }
    android_register(
        registration.sequence(),
        address,
        base,
        receipt,
        tid,
        scenario,
    )
}

#[cfg(android_observer)]
fn android_register(
    sequence: u64,
    address: u64,
    mapping_base: u64,
    mapping_token: u64,
    tid: u64,
    scenario: u64,
) -> u64 {
    use anomalous_veil_protocol::{
        exit_word_stage::caller_exit_word_stage_operation,
        loader_tid_policy::android_registered_gettid,
    };

    let stage = |word, status| {
        android_address_stage(caller_exit_word_stage_operation, sequence, word, status)
    };
    // The temporary TLS pages are writable, but the registered TID word
    // belongs to the linker. Preserve the accepted proposal across retries.
    stage(mapping_base, native_status::invalid);
    let token = stage(address, native_status::ok);
    stage(address, native_status::invalid);
    android_complete(sequence, tid, mapping_token, native_status::invalid);
    android_complete(sequence, tid + 1, token, native_status::invalid);
    let receipt = android_complete(sequence, tid, token, native_status::ok);

    let gettid = request();
    let same_tid = android_registered_gettid(gettid, receipt, tid).unwrap();
    if scenario == 4 {
        return gettid.sequence();
    }
    // A scalar gettid cannot spend the committed registration token.
    android_complete(gettid.sequence(), same_tid, token, native_status::invalid);
    let acknowledged = android_complete(gettid.sequence(), same_tid, 0, native_status::ok);
    let access = request();
    if scenario == 5 {
        android_require(access.sequence() == 7);
        return access.sequence();
    }
    android_access(
        access,
        acknowledged,
        mapping_base,
        token,
        scenario,
        same_tid,
    )
}

#[cfg(android_observer)]
fn android_access(
    access: invocation,
    acknowledged: u64,
    mapping_base: u64,
    spent_token: u64,
    scenario: u64,
    tid: u64,
) -> u64 {
    use anomalous_veil_protocol::loader_policy::android_faccessat;

    let sequence = access.sequence();
    let result = android_faccessat(access, acknowledged, |address| {
        let mut bytes = [0xa5u8; 13];
        let length = bytes.len() as u64;
        let destination = bytes.as_mut_ptr() as u64;
        let read = |ticket, source, status| {
            android_read(ticket, source, destination, length, status);
        };
        // Neither a stale ticket nor a different mapped source may touch
        // the same private buffer that will receive the real pathname.
        for (ticket, source) in [(acknowledged, address), (sequence, mapping_base)] {
            read(ticket, source, native_status::invalid);
            for byte in &bytes {
                // SAFETY: This task retains the initialized destination
                // across both calls. Observe each byte after each refusal.
                android_require(unsafe { ptr::read_volatile(byte) } == 0xa5);
            }
        }
        read(sequence, address, native_status::ok);
        Some(bytes)
    })
    .unwrap();
    android_complete(sequence, result, spent_token, native_status::invalid);
    let receipt = android_complete(sequence, result, 0, native_status::ok);
    let next = request();
    if scenario == 6 {
        android_require(next.sequence() == 8);
        return next.sequence();
    }
    android_entropy(next, receipt, mapping_base, scenario, tid)
}

#[cfg(android_observer)]
fn android_entropy(
    getrandom: invocation,
    acknowledged: u64,
    mapping_base: u64,
    scenario: u64,
    tid: u64,
) -> u64 {
    use anomalous_veil_protocol::{
        entropy_stage::{caller_entropy_stage_operation, entropy_bytes},
        loader_getrandom_policy::android_getrandom,
    };

    let address = android_getrandom(getrandom, acknowledged).unwrap();
    let sequence = getrandom.sequence();
    // The stale ticket and temporary TLS mapping cannot designate this
    // stack buffer. No payload is supplied to or read back by the observer.
    let stage = |ticket, destination, status| {
        android_address_stage(caller_entropy_stage_operation, ticket, destination, status)
    };
    stage(acknowledged, address, native_status::invalid);
    stage(sequence, mapping_base, native_status::invalid);
    let token = stage(sequence, address, native_status::ok);
    stage(sequence, address, native_status::invalid);
    android_complete(
        sequence,
        entropy_bytes,
        acknowledged,
        native_status::invalid,
    );
    android_complete(sequence, entropy_bytes - 1, token, native_status::invalid);
    // This delayed receipt must also acknowledge the full copied length.
    let receipt = android_complete_with_count(
        sequence,
        entropy_bytes,
        token,
        native_status::ok,
        entropy_bytes,
    );
    let next = request();
    if scenario == 7 {
        android_require(next.sequence() == 9);
        return next.sequence();
    }
    android_second_mapping(next, receipt, mapping_base, scenario, tid)
}

#[cfg(android_observer)]
fn android_second_mapping(
    mapping: invocation,
    acknowledged: u64,
    first_base: u64,
    scenario: u64,
    tid: u64,
) -> u64 {
    use anomalous_veil_protocol::{loader_anonymous_policy, source_mapping::page_size};

    let intent = loader_anonymous_policy::android_second_mapping(mapping, acknowledged).unwrap();
    // A page-sized request and the still-live TLS base both describe
    // different placements. Neither can complete this allocation.
    let (base, receipt) = android_publish_mapping(
        intent.sequence(),
        intent.byte_length(),
        page_size,
        0x1_4000_0000,
        first_base,
    );
    android_require(receipt == 9);
    let name = android_name_request(receipt, base, intent.byte_length(), 0x6000_1789);
    if scenario == 8 {
        return name;
    }
    android_name_mapping(name, base, scenario, tid)
}

#[cfg(android_observer)]
const stack_guard_bytes: u64 = 16_384;
#[cfg(android_observer)]
const signal_stack_bytes: u64 = 32_768;

#[cfg(android_observer)]
fn android_name_mapping(name: u64, base: u64, scenario: u64, tid: u64) -> u64 {
    // Only the pid is an input to sched_getscheduler. The supervisor
    // withholds unrelated registers after random-state initialization.
    let next = android_zero_then_args(name, 145, 0, 0, 0);
    if scenario == 9 {
        return next;
    }
    // The fixture has one ordinary thread. Return SCHED_OTHER (0) without
    // querying or changing the host scheduler.
    let receipt = android_scalar_reply(next, 0);
    let allocation = request();
    let intent = anomalous_veil_protocol::loader_anonymous_policy::android_stack_mapping(
        allocation, receipt,
    )
    .unwrap();
    if scenario == 10 {
        return allocation.sequence();
    }
    // The guard alone is too short. A reply reusing the still-live
    // random-state address cannot complete this new allocation either.
    let (stack, receipt) = android_publish_mapping(
        intent.sequence(),
        intent.byte_length(),
        stack_guard_bytes,
        6 << 30,
        base,
    );
    let protection = android_request(receipt + 1, 10);
    android_require_arguments(&protection, stack, stack_guard_bytes, 0);
    if scenario == 11 {
        return protection.sequence();
    }
    // Return success only for the four-page guard at the start of the
    // allocation just published.
    let descriptor = 0x7fff_0000_e930;
    let next = android_zero_then_args(protection.sequence(), 131, descriptor, 0, 0);
    if scenario == 12 {
        return next;
    }
    let name_sequence = android_register_altstack(next, descriptor, stack);
    if scenario == 13 {
        return name_sequence;
    }
    // The supervisor verifies the live stack label. Bionic then requests
    // read-only protection for the ten RELRO pages of the interpreter.
    let protection = android_zero_then_args(name_sequence, 10, 0x6018_0000, 40_960, 1);
    if scenario == 14 {
        return protection;
    }
    // Name only the zero-fill part of the following writable load.
    let name = android_name_request(
        android_scalar_reply(protection, 0),
        0x6018_d000,
        114_688,
        0x6000_d478,
    );
    if scenario == 15 {
        return name;
    }
    // Bionic temporarily reopens its four libc globals pages for writing.
    // Launch seventeen still stops before the first change.
    let mut sequence = name;
    for mode in [1u8, 3, 1] {
        sequence = android_zero_then_args(sequence, 10, 0x6019_8000, 16_384, u64::from(mode));
        if scenario == 16 {
            return sequence;
        }
    }
    android_thread_queries(sequence, tid, scenario)
}

#[cfg(android_observer)]
fn android_thread_queries(sequence: u64, tid: u64, scenario: u64) -> u64 {
    // Reuse the registered thread ID from this launch.
    // Both gettid requests must hide all six unused argument words.
    let mut receipt = android_scalar_reply(sequence, 0);
    for _ in 0..2 {
        let query = android_request(receipt + 1, 186);
        android_require_arguments(&query, 0, 0, 0);
        if scenario == 17 {
            return query.sequence();
        }
        receipt = android_scalar_reply(query.sequence(), tid);
    }
    let mapping = android_allocator_request(receipt);
    if scenario == 18 {
        return mapping;
    }
    // Reject both a second page and the existing stack base. Only
    // the new allocation can supply the following PR_SET_VMA span.
    let (page, receipt) = android_publish_mapping(mapping, 4096, 8192, 7 << 30, 6 << 30);
    let name = android_name_request(receipt, page, 4096, 0x6000_9406);
    if scenario == 19 {
        return name;
    }
    // Only the naming receipt for the first allocator page advances
    // Bionic to the next allocation. Leave the second page unallocated.
    android_allocator_request(android_scalar_reply(name, 0))
}

// Bionic uses the same six words for both 4 KiB requests, including
// the descriptor zero-extended through R8D. Their tickets differ.
#[cfg(android_observer)]
#[inline(never)]
fn android_allocator_request(receipt: u64) -> u64 {
    let mapping = android_request(receipt + 1, 9);
    android_require(matches!(
        mapping.arguments(),
        [0, 4096, 3, 0x22, 0xffff_ffff, 0]
    ));
    mapping.sequence()
}

// Keep the next request and its full argument check in one place. Only
// its sequence needs to survive until the next reply.
#[cfg(android_observer)]
#[inline(never)]
fn android_zero_then_args(sequence: u64, number: u64, first: u64, second: u64, third: u64) -> u64 {
    let next = android_request(android_scalar_reply(sequence, 0) + 1, number);
    android_require_arguments(&next, first, second, third);
    next.sequence()
}

// Share the full tuple check for requests with up to three inputs.
// The one-page observer requires every unused word to be zero.
#[cfg(android_observer)]
#[inline(never)]
fn android_require_arguments(request: &invocation, first: u64, second: u64, third: u64) {
    android_require(matches!(
        request.arguments(),
        [a, b, c, 0, 0, 0] if a == first && b == second && c == third
    ));
}

#[cfg(android_observer)]
#[inline(never)]
fn android_register_altstack(sequence: u64, address: u64, stack: u64) -> u64 {
    // The x86-64 stack_t record contains ss_sp, a 32-bit ss_flags
    // followed by padding, and ss_size. Accept only the entire writable
    // suffix of this launch's guarded allocation.
    let mut descriptor = [u64::MAX; 3];
    android_read(
        sequence,
        address,
        descriptor.as_mut_ptr() as u64,
        core::mem::size_of_val(&descriptor) as u64,
        native_status::ok,
    );
    let suffix = stack + stack_guard_bytes;
    android_require(
        descriptor[0] == suffix && descriptor[1] as u32 == 0 && descriptor[2] == signal_stack_bytes,
    );
    // PR_SET_VMA must name exactly the registered suffix.
    android_name_request(
        android_scalar_reply(sequence, 0),
        suffix,
        signal_stack_bytes,
        0x6000_89c6,
    )
}

// All four PR_SET_VMA calls use PR_SET_VMA_ANON_NAME. Check each
// range and the exact label pointer. The supervisor reads the live bytes.
#[cfg(android_observer)]
#[inline(never)]
fn android_name_request(receipt: u64, base: u64, bytes: u64, label: u64) -> u64 {
    let name = android_request(receipt + 1, 157);
    android_require(matches!(
        name.arguments(),
        [0x5356_4d41, 0, address, length, pointer, 0]
            if address == base && length == bytes && pointer == label
    ));
    name.sequence()
}

#[cfg(android_observer)]
#[inline(never)]
fn android_request(sequence: u64, number: u64) -> invocation {
    let next = request();
    android_require(next.sequence() == sequence && next.number() == number);
    next
}

// Reject a changed result first. Only a receipt for the pending
// sequence lets the observer advance to the next request.
#[cfg(android_observer)]
#[inline(never)]
fn android_scalar_reply(sequence: u64, result: u64) -> u64 {
    android_complete(sequence, result + 1, 0, native_status::invalid);
    android_complete(sequence, result, 0, native_status::ok)
}

#[cfg(android_observer)]
#[unsafe(no_mangle)]
extern "C" fn anomalous_linux_veil_run(role: u64, scenario: u64) -> ! {
    android_require(matches!(role, 1 | 2) && scenario <= 20);
    // SAFETY: The initialized canary follows the inert 128-byte prefix.
    android_require(
        unsafe { ptr::read_volatile(ptr::addr_of!(anomalous_linux_veil_data_canary)) }
            == 0x454c_465f_4441_5441,
    );
    if role == 1 {
        call(5, [0; 6]);
        panic!("native peer exit returned");
    }
    let first = android_request(1, 158);
    android_require_arguments(&first, 0x1002, 0x7fff_0000_fe28, 0);
    let held = if scenario == 0 {
        first.sequence()
    } else {
        android_thread_pointer(first, scenario)
    };
    call(
        complete_operation,
        [held, 0, completion_action::retire_caller as u64, 0, 0, 0],
    );
    panic!("Android observer retirement returned");
}

#[cfg(not(android_observer))]
#[unsafe(no_mangle)]
extern "C" fn anomalous_linux_veil_run(role: u64, reserved: u64) -> ! {
    assert!(matches!(role, 1 | 2) && reserved <= last_scenario);
    let policy = startup(role);
    #[cfg(feature = "loader-echo")]
    assert!(reserved >= stack_limit_scenario && policy.initial_break() == 0x4000_a000);
    #[cfg(all(feature = "loader-cat", not(feature = "loader-echo")))]
    assert!(reserved >= 29 && policy.initial_break() == 0x4000_b000);
    // SAFETY: This is the inspected initialized canary after the policy prefix.
    assert_eq!(
        unsafe { ptr::read_volatile(ptr::addr_of!(anomalous_linux_veil_data_canary)) },
        0x454c_465f_4441_5441
    );
    if role == 1 {
        call(5, [0; 6]);
        panic!("native peer exit returned");
    }
    let first = request();
    // Only arg0 belongs to brk; unused argument registers are not constrained.
    assert_eq!((first.number(), first.arguments()[0]), (12, 0));
    return_result(first.sequence(), policy.initial_break());
    let second = request();
    assert!(second.sequence() > first.sequence());
    assert_eq!((second.number(), second.arguments()[1]), (21, 4));
    copy_probes(second.sequence(), second.arguments()[0]);
    match loader_policy::evaluate_access(policy, second, |address| {
        caller_byte(second.sequence(), address)
    }) {
        access_outcome::returned(result) => return_result(second.sequence(), result as u64),
        access_outcome::unsupported => retire(second.sequence()),
    }
    let third = request();
    assert!(third.sequence() > second.sequence());
    assert_eq!(third.number(), 257);
    copy_probes(third.sequence(), third.arguments()[1]);
    match loader_policy::evaluate_openat(policy, third, |address| {
        caller_byte(third.sequence(), address)
    }) {
        access_outcome::returned(result) => return_result(third.sequence(), result as u64),
        access_outcome::unsupported => retire(third.sequence()),
    }
    let fourth = request();
    assert!(fourth.sequence() > third.sequence());
    // Each probe and subsequent byte read authenticates this new suspended
    // invocation. No source snapshot can reconstruct its live stack contents.
    copy_probes(fourth.sequence(), fourth.arguments()[1]);
    let mut path = [0; loader_policy::pathname_read_budget];
    let mut copied = 0;
    let length = loader_policy::capture_openat_path(fourth, |address| {
        let byte = caller_byte(fourth.sequence(), address)?;
        path[copied] = byte;
        copied += 1;
        Ok(byte)
    })
    .expect("incomplete live loader pathname capture");
    consume_file_source(fourth.sequence());
    loader_entry_files::run(fourth, &mut path, length - 1, reserved, policy)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: An unexpected path reaches the separately attributed failure UD2.
    unsafe { anomalous_linux_veil_failure_instruction() }
}
