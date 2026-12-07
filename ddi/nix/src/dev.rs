// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! DDI Implementation - TSRA Mock Device - Device Module

#![allow(unsafe_code)]

use std::fs::File;
use std::fs::OpenOptions;
use std::mem;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::Arc;

use bitfield_struct::bitfield;
use nix::ioctl_readwrite;
use parking_lot::RwLock;
use tsra_ddi_interface::*;
use tsra_ddi_mbor_codec::MborDecode;
use tsra_ddi_mbor_codec::MborDecoder;
use tsra_ddi_mbor_codec::MborEncoder;
use tsra_ddi_mbor_types::DdiAesOp;
use tsra_ddi_mbor_types::DdiDecoder;
use tsra_ddi_mbor_types::DdiDeviceKind;
use tsra_ddi_mbor_types::DdiOpReq;
use tsra_ddi_mbor_types::DdiRespHdr;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_mbor_types::MborError;
use tsra_ddi_mbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborResp;
use tsra_ddi_tbor_types::TborStatus;

///TsraCpGenericIoctlErrorKind
/// Enumeration values for ioctl error status
#[derive(PartialEq)]
enum TsraCpGenericIoctlErrorKind {
    /// Device or driver has no memory to
    /// satisfy the request
    NoMemory = 1,
    /// Application has provided an invalid
    /// cmdset.
    InvalidCmdset = 2,

    /// Input buffers provided in the command
    /// are more than 8k.
    InputBufferLargerThan8K = 3,

    /// Output buffers provided in the command are
    /// more than 8k
    OutputBufferLargerThan8K = 4,

    /// Input buffer is invalid
    ///
    InvalidInputBuffer = 5,

    // Accessing some or all of the input buffer
    // resulted in an error
    InputBufferAccessError = 6,

    /// Output buffer is invalid
    InvalidOutputBuffer = 7,

    // accessing some or all of the output buffer
    // resulted in an error
    OutputBufferAccessError = 8,

    /// Process issuing the ioctl does
    /// not own the file handle
    InvalidFDOwner = 9,

    /// An error was encountered submitting
    /// the request to the Tessera device.
    DeviceSubmissionError = 10,

    /// The limit on the number of sessions allowed
    /// on a file handle has been reached.
    SessionLimitReached = 11,

    /// Application was trying to submit an operation
    /// that requires a session but no session has been
    /// opened on the file handle.
    NoExistingSession = 12,

    /// Driver has received an opcode that is not defined
    InvalidOpcode = 13,

    /// Session id in request does not match id in context
    SessionIdMismatch = 14,

    /// IO abort is in progress by Driver
    DriverAbortInProgress = 0x04000001,

    /// Driver aborted the IO request
    DriverAbortedIo = 0x04000002,
}

impl TryFrom<u32> for TsraCpGenericIoctlErrorKind {
    type Error = u32;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            x if x == TsraCpGenericIoctlErrorKind::NoMemory as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::NoMemory)
            }
            x if x == TsraCpGenericIoctlErrorKind::InvalidCmdset as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InvalidCmdset)
            }
            x if x == TsraCpGenericIoctlErrorKind::InputBufferLargerThan8K as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InputBufferLargerThan8K)
            }
            x if x == TsraCpGenericIoctlErrorKind::OutputBufferLargerThan8K as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::OutputBufferLargerThan8K)
            }
            x if x == TsraCpGenericIoctlErrorKind::InvalidInputBuffer as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InvalidInputBuffer)
            }
            x if x == TsraCpGenericIoctlErrorKind::InputBufferAccessError as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InputBufferAccessError)
            }
            x if x == TsraCpGenericIoctlErrorKind::InvalidOutputBuffer as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InvalidOutputBuffer)
            }
            x if x == TsraCpGenericIoctlErrorKind::OutputBufferAccessError as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::OutputBufferAccessError)
            }
            x if x == TsraCpGenericIoctlErrorKind::InvalidFDOwner as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InvalidFDOwner)
            }
            x if x == TsraCpGenericIoctlErrorKind::DeviceSubmissionError as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::DeviceSubmissionError)
            }
            x if x == TsraCpGenericIoctlErrorKind::SessionLimitReached as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::SessionLimitReached)
            }
            x if x == TsraCpGenericIoctlErrorKind::NoExistingSession as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::NoExistingSession)
            }
            x if x == TsraCpGenericIoctlErrorKind::InvalidOpcode as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::InvalidOpcode)
            }
            x if x == TsraCpGenericIoctlErrorKind::SessionIdMismatch as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::SessionIdMismatch)
            }
            x if x == TsraCpGenericIoctlErrorKind::DriverAbortInProgress as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::DriverAbortInProgress)
            }
            x if x == TsraCpGenericIoctlErrorKind::DriverAbortedIo as u32 => {
                Ok(TsraCpGenericIoctlErrorKind::DriverAbortedIo)
            }
            _ => Err(value)?,
        }
    }
}

/// Definitions for structures and ioctl codes for the
/// ioctl implemented by the Linux driver for session validation
///

#[derive(Default)]
#[repr(C)]
pub struct TsraIoctlHeader {
    ioctl_data_size: u32,
    app_cmd_id: u32,
    timeout: u32,
    rsvd: u32,
}

/// Application-chosen tag stamped on every IOCTL request, surfaced back by
/// the driver in diagnostics.
const APP_CMD_ID: u32 = 0xCD1D_DEAD;

/// SQE opcode that routes the command through the firmware's TBOR
/// dispatcher (see `fw/core/lib/src/op.rs::OP_TBOR`).
const OP_TBOR: u16 = 2;

/// Secure IOCTL capability probe; does not submit a device command.
const TSRA_TBOR_TRANSPORT_OP_PROBE: u32 = 0;
/// TBOR request/response encrypted under the session transport keys.
const TSRA_TBOR_TRANSPORT_OP_SECURE: u32 = 1;
/// Tear down the session named by the transport request.
const TSRA_TBOR_TRANSPORT_OP_FLUSH_SESSION: u32 = 2;

/// Timeout (in milliseconds) applied to all driver IOCTLs.
const TSRA_IOCTL_TIMEOUT_MS: u32 = 100;

#[repr(u16)]
pub enum TsraCpCmdSet {
    Generic = 0,
    /// Selects the driver's data-transfer path, which attaches the
    /// OOB Metadata Page to the SQE.
    DataXfer = 1,
}

#[bitfield(u8)]
struct SessionControlFlags {
    /// opcode carried in the sqe
    /// specifies whether the opcode
    /// is of type open, close, in or
    /// none
    #[bits(2)]
    pub kind: u8,

    /// valid_session_id
    /// When set to true, this indicates
    /// that the session id in the SQE is
    /// defined.
    #[bits(1)]
    pub session_id_is_valid: bool,

    /**
    reserved
    */
    #[bits(5)]
    pub _rsvd1: u8,
}

#[repr(C)]
pub struct TsraCpGenericIoctlIndata {
    context: u64,
    /// SQE opcode. Driver UAPI field `opc` (`tsra_cp_generic_ioctl_indata::opc`
    /// in `tsra_hsm_dev_ioctl.h`) — not actually reserved, despite the
    /// `ddi/win` equivalent field being named `opc` while this one was
    /// historically mis-transcribed as `rsvd1`.
    opc: u16,
    command_set: TsraCpCmdSet,
    rsvd2: u8,
    src_length: u32,
    src_buf: *const u8, // ptr
    dst_length: u32,
    dst_buf: *mut u8, // ptr
    session_control_flags: SessionControlFlags,
    rsvd4: u8,
    session_id: u16,
    rsvd5: [u8; 16],
}

impl Default for TsraCpGenericIoctlIndata {
    fn default() -> Self {
        Self {
            context: 0,
            opc: 0,
            command_set: TsraCpCmdSet::Generic,
            rsvd2: 0,
            src_length: 0,
            src_buf: std::ptr::null(),
            dst_length: 0,
            dst_buf: std::ptr::null_mut(),
            session_control_flags: SessionControlFlags {
                ..Default::default()
            },
            rsvd4: 0,
            session_id: 0,
            rsvd5: [0; 16],
        }
    }
}

/// TsraCpGenericIoctlOutdata
/// Output buffer returned by device
/// for HSM generic commands
#[derive(Default)]
#[repr(C)]
pub struct TsraCpGenericIoctlOutdata {
    /// context echoed back to the output
    /// buffer from input buffer
    context: u64,

    /// device specific status
    /// 0 is success
    /// This status is when the command
    /// has reached the device but there is
    /// a failure seen on the device.
    status: u32,

    /// Number of bytes transferred by the device
    /// to the user buffers. Device and command
    /// specific
    byte_count: u32,

    /// Information about ioctl in case ioctl has
    /// failed. See TsraCpGenericIoctlErrorKind
    /// This field is defined only if ioctl has
    /// failed.
    ioctl_status: u32,
}

#[derive(Default)]
#[repr(C)]
pub struct TsraCpGenericCmd {
    hdr: TsraIoctlHeader,
    in_data: TsraCpGenericIoctlIndata,
    out_data: TsraCpGenericIoctlOutdata,
}

#[derive(Default)]
#[repr(C)]
struct TborTransport {
    op: u32,
    frame_id: u32,
    key_index: u32,
    aad_length: u32,
    tag: [u8; 16],
    iv: [u8; 12],
    error: u16,
    reserved: u16,
}

#[derive(Default)]
#[repr(C)]
struct TborSecureCmd {
    generic: TsraCpGenericCmd,
    data_xfer: DataXferBuffers,
    transport: TborTransport,
}

/// IOCTL sequence for `TSRA_CTRL_PATH_ENCRYPT_DECRYPT` (sealed TBOR transport).
const TSRA_HSM_IOC_SEQ_TBOR_SECURE: u8 = 0x08;

ioctl_readwrite!(
    tsra_ctrl_path_encrypt_decrypt_ioctl,
    TSRA_HSM_IOC_MAGIC,
    TSRA_HSM_IOC_SEQ_TBOR_SECURE,
    TborSecureCmd
);

#[cfg(test)]
#[path = "secure_tests.rs"]
mod secure_tests;

/// IOCTL type defined by the Linux driver UAPI.
const TSRA_HSM_IOC_MAGIC: u8 = b'B';

/// IOCTL sequence used for generic control-path commands.
const TSRA_HSM_IOC_SEQ: u8 = 0x03;

ioctl_readwrite!(
    tsra_ctrl_cmd_generic_ioctl,
    TSRA_HSM_IOC_MAGIC,
    TSRA_HSM_IOC_SEQ,
    TsraCpGenericCmd
);

/// Maximum number of OOB buffers accepted by the data-transfer IOCTL.
///
/// This application-facing limit determines the IOCTL buffer layout and must
/// remain synchronized with the loaded driver.
const TSRA_MAX_DATA_XFER_BUFFERS: usize = 64;

/// Maximum size of one OOB buffer accepted by the Linux driver.
///
/// Requests exceeding this limit are rejected before issuing the IOCTL.
const TSRA_MAX_DATA_XFER_PER_BUFFER: u32 = 64 * 1024;

/// Describes one caller-supplied OOB buffer for the driver.
///
/// Its layout matches one anonymous `{ xfer_length, flags, buf_addr }`
/// entry in `struct tsra_hsm_dataxfer_buffers`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DataXferBuffer {
    xfer_length: u32,
    /// `TSRA_DATA_XFER_BUF_*` flags; occupies what was implicit padding.
    flags: u32,
    buffer_addr: *const u8,
}

/// `DataXferBuffer::flags` bit: the device writes this buffer
/// (`DMA_FROM_DEVICE`) instead of reading it.
const TSRA_DATA_XFER_BUF_DEV_WRITE: u32 = 0x1;

/// One out-of-band item passed to [`DdiNixDev::exec_tbor`].
struct OobRaw {
    addr: *const u8,
    len: usize,
    dev_write: bool,
}

/// Contains the caller-supplied OOB buffers for one data-transfer IOCTL.
///
/// Its layout matches `struct tsra_hsm_dataxfer_buffers`.
#[repr(C)]
#[derive(Clone, Copy)]
struct DataXferBuffers {
    buffer_count: u32,
    buffers: [DataXferBuffer; TSRA_MAX_DATA_XFER_BUFFERS],
    reserved: [u32; 128],
}

impl Default for DataXferBuffers {
    fn default() -> Self {
        Self {
            buffer_count: 0,
            buffers: [DataXferBuffer::default(); TSRA_MAX_DATA_XFER_BUFFERS],
            reserved: [0; 128],
        }
    }
}

/// Linux data-transfer IOCTL payload.
///
/// Its layout matches `struct tsra_ctrl_data_xfer_cmd`.
#[repr(C)]
#[derive(Default)]
struct TsraCpDataXferCmd {
    generic_cmd: TsraCpGenericCmd,
    data_xfer: DataXferBuffers,
}

/// IOCTL sequence for `TSRA_CTRL_PATH_DATA_XFER`.
const TSRA_HSM_IOC_SEQ_DATA_XFER: u8 = 0x07;
ioctl_readwrite!(
    tsra_ctrl_path_data_xfer,
    TSRA_HSM_IOC_MAGIC,
    TSRA_HSM_IOC_SEQ_DATA_XFER,
    TsraCpDataXferCmd
);

// Fast path ioctl definitions and structures

///TsraFpIoctlErrorKind
/// Enumeration values for ioctl error status
/// in fast path
#[derive(PartialEq)]
enum TsraFpIoctlErrorKind {
    /// Device or driver has no memory to
    /// satisfy the request
    NoMemory = 100,

    /// Application has provided an invalid
    /// input buffer
    InvalidInputBuffer = 101,

    /// Unable to access input buffer
    InputBufferAccessError = 102,

    /// INvalid destination buffer
    InvalidOutputBuffer = 103,

    /// error accessing destination buffer
    OutputBufferAccessError = 104,

    /// Process issuing the ioctl does
    /// not own the file handle
    InvalidFDOwner = 105,

    /// Unable to submit command to device
    DeviceSubmissionError = 106,

    /// Session id does not match
    /// Session id provided for the operation
    /// does not match the session id registered
    /// with the file handle
    InvalidSessionId = 107,

    /// Short app id does not match
    /// Short app id provided for the operation
    /// does not match the short app id registered
    /// for the file handle
    InvalidShortAppId = 108,

    /// There is no session id registered on the
    /// handle
    NoValidSessionId = 109,

    ///There is a valid session id but there is no
    /// short app id
    NoValidShortAppId = 110,

    /// Device has no FP queues
    NoFPQueuesCreated = 111,

    /// Ioctl has invalid cypher type
    InvalidCypherType = 112,

    /// Ioctl has invalid frame type
    InvalidFrameType = 113,

    ///Ioctl has invalid opcode
    InvalidOpcode = 114,

    ///Input buffer is above maximum length
    /// allowed for DMA
    InputBufferLengthAboveMax = 115,

    ///Output buffer is above maximum length
    /// allowed for DMA
    OutputBufferLengthAboveMax = 116,

    ///Aes Gcm ioctl validation failed
    AesGcmIoctlValidationFailed = 117,

    ///Aes Xts ioctl validation failed
    AesXtsIoctlValidationFailed = 118,
}

impl TryFrom<u32> for TsraFpIoctlErrorKind {
    type Error = u32;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            x if x == TsraFpIoctlErrorKind::NoMemory as u32 => Ok(TsraFpIoctlErrorKind::NoMemory),
            x if x == TsraFpIoctlErrorKind::InvalidInputBuffer as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidInputBuffer)
            }
            x if x == TsraFpIoctlErrorKind::InputBufferAccessError as u32 => {
                Ok(TsraFpIoctlErrorKind::InputBufferAccessError)
            }
            x if x == TsraFpIoctlErrorKind::InvalidOutputBuffer as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidOutputBuffer)
            }
            x if x == TsraFpIoctlErrorKind::InvalidInputBuffer as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidInputBuffer)
            }
            x if x == TsraFpIoctlErrorKind::InputBufferAccessError as u32 => {
                Ok(TsraFpIoctlErrorKind::InputBufferAccessError)
            }
            x if x == TsraFpIoctlErrorKind::InvalidOutputBuffer as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidOutputBuffer)
            }
            x if x == TsraFpIoctlErrorKind::OutputBufferAccessError as u32 => {
                Ok(TsraFpIoctlErrorKind::OutputBufferAccessError)
            }
            x if x == TsraFpIoctlErrorKind::InvalidFDOwner as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidFDOwner)
            }
            x if x == TsraFpIoctlErrorKind::DeviceSubmissionError as u32 => {
                Ok(TsraFpIoctlErrorKind::DeviceSubmissionError)
            }
            x if x == TsraFpIoctlErrorKind::InvalidSessionId as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidSessionId)
            }
            x if x == TsraFpIoctlErrorKind::InvalidShortAppId as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidShortAppId)
            }
            x if x == TsraFpIoctlErrorKind::InvalidOpcode as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidOpcode)
            }
            x if x == TsraFpIoctlErrorKind::NoValidSessionId as u32 => {
                Ok(TsraFpIoctlErrorKind::NoValidSessionId)
            }
            x if x == TsraFpIoctlErrorKind::NoValidShortAppId as u32 => {
                Ok(TsraFpIoctlErrorKind::NoValidShortAppId)
            }
            x if x == TsraFpIoctlErrorKind::NoFPQueuesCreated as u32 => {
                Ok(TsraFpIoctlErrorKind::NoFPQueuesCreated)
            }
            x if x == TsraFpIoctlErrorKind::InvalidCypherType as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidCypherType)
            }
            x if x == TsraFpIoctlErrorKind::InvalidFrameType as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidFrameType)
            }
            x if x == TsraFpIoctlErrorKind::InvalidOpcode as u32 => {
                Ok(TsraFpIoctlErrorKind::InvalidOpcode)
            }
            x if x == TsraFpIoctlErrorKind::AesGcmIoctlValidationFailed as u32 => {
                Ok(TsraFpIoctlErrorKind::AesGcmIoctlValidationFailed)
            }
            x if x == TsraFpIoctlErrorKind::AesXtsIoctlValidationFailed as u32 => {
                Ok(TsraFpIoctlErrorKind::AesXtsIoctlValidationFailed)
            }
            x if x == TsraFpIoctlErrorKind::InputBufferLengthAboveMax as u32 => {
                Ok(TsraFpIoctlErrorKind::InputBufferLengthAboveMax)
            }
            x if x == TsraFpIoctlErrorKind::OutputBufferLengthAboveMax as u32 => {
                Ok(TsraFpIoctlErrorKind::OutputBufferLengthAboveMax)
            }
            _ => Err(value)?,
        }
    }
}

#[repr(C)]
pub struct TsraIoctlUserBuffer {
    src_buf: *const u8,
    src_length: u32,
    dst_buf: *mut u8,
    dst_length: u32,
}

impl Default for TsraIoctlUserBuffer {
    fn default() -> Self {
        Self {
            src_buf: std::ptr::null(),
            src_length: 0,
            dst_buf: std::ptr::null_mut(),
            dst_length: 0,
        }
    }
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct FpGcmParams {
    kid: u32,
    tag: [u8; 16],
    iv: [u8; 12],
    aad_data_len: u32,
    aligned_aad_data_len: u32,
    enable_gcm_work_around: u8,
    rsvd: [u8; 3],
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct FpXtsParams {
    data_unit_len: u16,
    rsvd: u16,
    key_id1: u32,
    key_id2: u32,
    tweak: [u8; 16],
}

#[repr(C)]
#[derive(Copy, Clone)]
union XtsOrGcmParams {
    gcm: FpGcmParams,
    xts: FpXtsParams,
}

#[repr(C)]
pub struct TsraFpIoctlIndata {
    context: u64,
    opc: u8,
    cypher: u8,
    rsvd1: u16,
    user_buffers: TsraIoctlUserBuffer,
    frame_type: u8,
    session_id: u16,
    short_app_id: u8,
    xts_or_gcm: XtsOrGcmParams,
    rsvd2: [u32; 30],
}

///FpXtsDul
/// Encodings for
/// Xts data unit length
enum FpXtsDul {
    ///Dul == length of
    /// source buffer
    XtsDulFull = 0,

    ///Dul == 512bytes
    XtsDul512 = 1,

    ///Dul == 4096 bytes
    XtsDul4k = 2,

    ///Dul == 8192 bytes
    XtsDul8k = 3,
}

impl Default for TsraFpIoctlIndata {
    fn default() -> Self {
        TsraFpIoctlIndata {
            xts_or_gcm: XtsOrGcmParams {
                gcm: FpGcmParams::default(),
            },
            context: 0,
            opc: 0,
            cypher: 0,
            rsvd1: 0u16,
            user_buffers: TsraIoctlUserBuffer::default(),
            frame_type: 0,
            session_id: 0,
            short_app_id: 0,
            rsvd2: [0; 30],
        }
    }
}

//struct TsraFpIoctlOutData
//Output buffer returned by driver
//to indicate status of an operation
//ctxt :- User provided context in input buffer
//status :- Device status
//cmd_spec_data :- Data returned by device
//ioctl_status :- If ioctl fails, contains status
#[derive(Default)]
#[repr(C)]
pub struct TsraFpIoctlOutData {
    ctxt: u64,
    device_status: u32,
    cmd_spec_data: [u8; 16],
    byte_count: u32,
    ioctl_status: u32,
    pub fips_approved: bool,
    pub reserved: [u8; 3],
    pub iv_from_device: [u8; 12],
    rsvd: [u32; 26],
}

#[derive(Default)]
#[repr(C)]
pub struct TsraFpCmd {
    hdr: TsraIoctlHeader,
    in_data: TsraFpIoctlIndata,
    out_data: TsraFpIoctlOutData,
}

#[allow(unused)]
const TSRA_FP_IOC_XTS: u8 = 0x0B;
const TSRA_FP_IOC_GCM: u8 = 0x0C;

/*
 * Define ioctl codes for xts and gcm
 */
ioctl_readwrite!(
    tsra_fp_ioctl_cmd_xts,
    TSRA_HSM_IOC_MAGIC,
    TSRA_FP_IOC_XTS,
    TsraFpCmd
);

ioctl_readwrite!(
    tsra_fp_ioctl_cmd_gcm,
    TSRA_HSM_IOC_MAGIC,
    TSRA_FP_IOC_GCM,
    TsraFpCmd
);

#[allow(unused)]
#[derive(PartialEq)]
pub enum AbortType {
    Reserved = 0, // Reserved for driver use, driver will fail the IOCTL if this value is used.
    AppLevelTwoNssr = 1, // Perform a Level-Two abort but use SubSystem Reset
    AppLevelTwoCtrlReset = 2, // Perform a Disable/Enable Of Controller
}

#[derive(Default)]
#[repr(C)]
struct ResetDeviceIoctlInData {
    abort_type: u32,
    rsvd: [u32; 20],
}

#[derive(Default)]
#[repr(C)]
struct ResetDeviceIoctlOutData {
    abort_sts: u32,
    rsvd: [u32; 20],
}

#[derive(Default)]
#[repr(C)]
struct ResetDeviceData {
    pub hdr: TsraIoctlHeader,
    pub ctxt: u64,
    pub rst_in_data: ResetDeviceIoctlInData,
    pub rst_out_data: ResetDeviceIoctlOutData,
    rsvd: [u32; 20],
}

pub const TSRA_IOCTL_RESET_DEVICE: u32 = 0x6;

ioctl_readwrite!(
    tsra_reset_device,
    TSRA_HSM_IOC_MAGIC,
    TSRA_IOCTL_RESET_DEVICE as u8,
    ResetDeviceData
);

// constants for fp ioctl operations
const TSRA_FP_IOCTL_FRAME_TYPE_AES: u8 = 1;
const TSRA_FP_IOCTL_AES_CYPHER_GCM: u8 = 0;
#[allow(unused)]
const TSRA_FP_IOCTL_AES_CYPHER_XTS: u8 = 1;
const TSRA_FP_IOCTL_OP_TYPE_ENCRYPT: u8 = 0;
const TSRA_FP_IOCTL_OP_TYPE_DECRYPT: u8 = 1;

/// DDI Implementation - TSRA Linux Device
#[derive(Debug, Clone)]
pub struct DdiNixDev {
    // File handle
    file: Arc<RwLock<File>>,
    // Device kind — fixed to `Physical` since this backend wraps the
    // real Linux device driver.
    device_kind: DdiDeviceKind,
}

impl DdiNixDev {
    fn pci_identity(&self, sys_dev_char: &Path) -> DdiResult<(u16, u16)> {
        let metadata = self.file.read().metadata().map_err(DdiError::IoError)?;
        if !metadata.file_type().is_char_device() {
            tracing::warn!("Device discovery requires a character-device handle");
            return Err(DdiError::DeviceNotFound);
        }
        let dev = metadata.rdev();
        let path = sys_dev_char
            .join(format!(
                "{}:{}",
                nix::libc::major(dev),
                nix::libc::minor(dev)
            ))
            .join("device");
        let read_id = |name| -> DdiResult<u16> {
            let value = std::fs::read_to_string(path.join(name)).map_err(DdiError::IoError)?;
            value
                .trim()
                .strip_prefix("0x")
                .and_then(|hex| u16::from_str_radix(hex, 16).ok())
                .ok_or_else(|| {
                    tracing::warn!(name, "Invalid PCI identity in sysfs");
                    DdiError::DeviceInfoIoctlInvalidData
                })
        };
        Ok((read_id("vendor")?, read_id("device")?))
    }

    fn discover_with(
        (vendor, device): (u16, u16),
        probe: impl FnOnce() -> DdiResult<()>,
    ) -> DdiResult<DdiDeviceInfo> {
        let model = DdiDeviceModel::from_pci_ids(vendor, device).ok_or_else(|| {
            tracing::warn!(vendor, device, "Unrecognized PCI device identity");
            DdiError::DeviceNotFound
        })?;
        if model == DdiDeviceModel::Duo {
            probe()?;
        }
        Ok(DdiDeviceInfo { model })
    }

    /// Probe the Gen2 secure IOCTL without allocating a firmware session.
    ///
    /// Older drivers return an unsupported-IOCTL error (ENOTTY/EBADRQC);
    /// callers must not start a handshake they cannot finish or flush.
    pub fn check_secure_transport(&self) -> DdiResult<()> {
        self.exec_secure_ioctl(
            TSRA_TBOR_TRANSPORT_OP_PROBE,
            0,
            &[],
            DdiTransportSeal::default(),
        )
        .map(|_| ())
    }

    /// Wrap an existing open file description without reopening the device.
    ///
    /// This preserves the driver's file ownership and per-file session state.
    pub fn from_file(file: File) -> Self {
        Self {
            file: Arc::new(RwLock::new(file)),
            device_kind: DdiDeviceKind::Physical,
        }
    }

    pub(crate) fn open(path: &str) -> DdiResult<Self> {
        tracing::debug!("{:?} {}", path, "Opening DdiNixDev");

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(Path::new(path))
            .map_err(DdiError::IoError)?;

        Ok(Self {
            file: Arc::new(RwLock::new(file)),
            device_kind: DdiDeviceKind::Physical,
        })
    }

    fn map_ioctl_status(&self, ioctl_status: u32) -> Result<u32, DdiError> {
        match TsraCpGenericIoctlErrorKind::try_from(ioctl_status) {
            Ok(TsraCpGenericIoctlErrorKind::SessionLimitReached) => {
                return Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionLimitReached,
                ));
            }

            Ok(TsraCpGenericIoctlErrorKind::NoExistingSession) => {
                return Err(DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession));
            }

            Ok(TsraCpGenericIoctlErrorKind::SessionIdMismatch) => {
                return Err(DdiError::DdiStatus(
                    DdiStatus::FileHandleSessionIdDoesNotMatch,
                ));
            }

            Ok(TsraCpGenericIoctlErrorKind::DeviceSubmissionError) => {
                return Err(DdiError::DeviceNotReady);
            }

            Ok(TsraCpGenericIoctlErrorKind::DriverAbortInProgress) => {
                return Err(DdiError::DriverError(DriverError::IoAbortInProgress));
            }

            Ok(TsraCpGenericIoctlErrorKind::DriverAbortedIo) => {
                return Err(DdiError::DriverError(DriverError::IoAborted));
            }
            _ => {}
        }

        match TsraFpIoctlErrorKind::try_from(ioctl_status) {
            Ok(TsraFpIoctlErrorKind::AesXtsIoctlValidationFailed) => {
                return Err(DdiError::InvalidParameter);
            }

            Ok(TsraFpIoctlErrorKind::AesGcmIoctlValidationFailed) => {
                return Err(DdiError::InvalidParameter);
            }
            _ => {}
        }

        Ok(ioctl_status)
    }

    /// Same as [`Self::map_ioctl_status`] but for callers executing a
    /// **TBOR** command. Driver-layer session-scoping rejections
    /// (per-fd `TSRA_MAX_SESSIONS_PER_FD` bookkeeping — id mismatch,
    /// limit reached) are surfaced as
    /// `DdiError::TborStatus(TborStatus::FileHandle*)` instead of
    /// `DdiError::DdiStatus(DdiStatus::FileHandle*)`, so callers see a
    /// TBOR status for a TBOR command regardless of which layer of
    /// the stack (driver vs FW) produced the rejection. The
    /// `FileHandle*` variants exist in both `DdiStatus` and
    /// `TborStatus` with identical numeric encodings, so this is a
    /// pure type-level remap.
    fn map_ioctl_status_tbor(&self, ioctl_status: u32) -> Result<u32, DdiError> {
        match TsraCpGenericIoctlErrorKind::try_from(ioctl_status) {
            Ok(TsraCpGenericIoctlErrorKind::SessionLimitReached) => {
                return Err(DdiError::TborStatus(
                    TborStatus::FileHandleSessionLimitReached,
                ));
            }
            Ok(TsraCpGenericIoctlErrorKind::NoExistingSession) => {
                return Err(DdiError::TborStatus(TborStatus::SessionNotFound));
            }
            Ok(TsraCpGenericIoctlErrorKind::SessionIdMismatch) => {
                return Err(DdiError::TborStatus(
                    TborStatus::FileHandleSessionIdDoesNotMatch,
                ));
            }
            _ => {}
        }
        self.map_ioctl_status(ioctl_status)
    }

    fn exec_secure_ioctl(
        &self,
        op: u32,
        session_id: u16,
        payload: &[u8],
        seal: DdiTransportSeal,
    ) -> DdiResult<(Vec<u8>, DdiTransportSeal)> {
        self.exec_secure_ioctl_with(op, session_id, payload, seal, &[], |cmd| {
            // SAFETY: cmd and its buffers remain valid until the synchronous IOCTL completes.
            unsafe { tsra_ctrl_path_encrypt_decrypt_ioctl(self.file.read().as_raw_fd(), cmd) }
        })
    }

    fn exec_secure_ioctl_with(
        &self,
        op: u32,
        session_id: u16,
        payload: &[u8],
        seal: DdiTransportSeal,
        oob: &[OobRaw],
        submit: impl FnOnce(&mut TborSecureCmd) -> nix::Result<i32>,
    ) -> DdiResult<(Vec<u8>, DdiTransportSeal)> {
        /// Maximum payload/response size accepted by the sealed TBOR
        /// transport IOCTL.
        const MAX_SECURE_PAYLOAD_LEN: usize = 8192;

        if payload.len() > MAX_SECURE_PAYLOAD_LEN
            || (op == TSRA_TBOR_TRANSPORT_OP_SECURE && payload.is_empty())
            || !matches!(
                op,
                TSRA_TBOR_TRANSPORT_OP_PROBE
                    | TSRA_TBOR_TRANSPORT_OP_SECURE
                    | TSRA_TBOR_TRANSPORT_OP_FLUSH_SESSION
            )
            || (op != TSRA_TBOR_TRANSPORT_OP_SECURE && (!payload.is_empty() || !oob.is_empty()))
            || oob.len() > TSRA_MAX_DATA_XFER_BUFFERS
            || oob.iter().any(|item| {
                item.addr.is_null()
                    || item.len == 0
                    || item.len > TSRA_MAX_DATA_XFER_PER_BUFFER as usize
            })
        {
            tracing::warn!(
                op,
                payload_length = payload.len(),
                oob_len = oob.len(),
                "Invalid secure IOCTL request"
            );
            return Err(DdiError::InvalidParameter);
        }
        let mut response = if op == TSRA_TBOR_TRANSPORT_OP_SECURE {
            vec![0u8; MAX_SECURE_PAYLOAD_LEN]
        } else {
            Vec::new()
        };
        let mut cmd = TborSecureCmd::default();
        cmd.generic.hdr.ioctl_data_size = mem::size_of::<TborSecureCmd>() as u32;
        cmd.generic.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;
        // The driver hard-requires `opc == 2` for this secure/encrypted
        // TBOR ioctl too (see `tsra_hsm_gen2_validate_secure_cmd`'s
        // `generic->in.opc != 2` check), so this reuses the same
        // OP_TBOR constant as the plain TBOR path rather than a distinct
        // value.
        cmd.generic.in_data.opc = OP_TBOR;
        cmd.generic.in_data.session_control_flags = SessionControlFlags::new()
            .with_kind(3)
            .with_session_id_is_valid(true);
        cmd.generic.in_data.session_id = session_id;
        cmd.generic.in_data.command_set = if oob.is_empty() {
            TsraCpCmdSet::Generic
        } else {
            TsraCpCmdSet::DataXfer
        };
        cmd.data_xfer.buffer_count = oob.len() as u32;
        for (dst, item) in cmd.data_xfer.buffers.iter_mut().zip(oob) {
            *dst = DataXferBuffer {
                xfer_length: item.len as u32,
                flags: if item.dev_write {
                    TSRA_DATA_XFER_BUF_DEV_WRITE
                } else {
                    0
                },
                buffer_addr: item.addr,
            };
        }
        cmd.generic.in_data.src_length = payload.len() as u32;
        cmd.generic.in_data.dst_length = response.len() as u32;
        if !payload.is_empty() {
            cmd.generic.in_data.src_buf = payload.as_ptr();
        }
        if !response.is_empty() {
            cmd.generic.in_data.dst_buf = response.as_mut_ptr();
        }
        cmd.transport.op = op;
        cmd.transport.tag = seal.tag;
        cmd.transport.iv = seal.iv;
        let result = submit(&mut cmd);
        self.map_ioctl_status_tbor(cmd.generic.out_data.ioctl_status)?;
        result.map_err(DdiError::NixError)?;
        if cmd.generic.out_data.status != 0 {
            return Err(DdiError::DdiError(cmd.generic.out_data.status));
        }
        if cmd.transport.error != 0 || cmd.generic.out_data.byte_count as usize > response.len() {
            return Err(DdiError::InvalidParameter);
        }
        response.truncate(cmd.generic.out_data.byte_count as usize);
        Ok((
            response,
            DdiTransportSeal {
                iv: cmd.transport.iv,
                tag: cmd.transport.tag,
            },
        ))
    }

    /// Shared TBOR exec path (see [`DdiDev::exec_op_tbor`]). `oob` items
    /// must stay borrowed by the caller for the duration of the call.
    fn exec_tbor<T: TborOpReq>(
        &self,
        api_rev: (u16, u16),
        req: &T,
        oob: &[OobRaw],
    ) -> DdiResult<T::OpResp> {
        // Determine whether this TBOR call needs to route through
        // the driver's Large-Data-Transfer path.
        // When `oob` is non-empty, the driver
        // pins those user buffers and attaches a 4 KB Metadata Page — reported to
        // firmware via `sqe.src_data.metadata_with_session
        // .metadata_page_addr` and gated by
        // `sqe.cmd.set == CP_CMD_SET_DATA_XFER (0x1)`. Gen1 uses SGL segment
        // descriptors; Gen2 translates to Duo's indexed Data Block descriptors
        // and DW2-4 OOB fields, without changing this public IOCTL layout.
        if oob.len() > TSRA_MAX_DATA_XFER_BUFFERS
            || oob
                .iter()
                .any(|item| item.len == 0 || item.len > TSRA_MAX_DATA_XFER_PER_BUFFER as usize)
        {
            return Err(DdiError::InvalidParameter);
        }
        let use_data_xfer = !oob.is_empty();

        const REQ_BUF_LEN: usize = 8192;
        const RESP_BUF_LEN: usize = 8192;

        // ── 1. Encode the TBOR request ───────────────────────────
        let mut req_buf = [0u8; REQ_BUF_LEN];
        let req_bytes = req.encode_request(&mut req_buf, api_rev)?;
        let req_len = req_bytes.len();

        // Do not log raw request bytes: TBOR requests can carry
        // sensitive material (e.g. `TborPskChangeReq.psk_envelope`).
        // Opcode + length is enough to trace the transport path.
        tracing::debug!(opcode = T::OPCODE, req_len, "TBOR request encoded");

        let mut resp_buf = Box::<[u8; RESP_BUF_LEN]>::new([0u8; RESP_BUF_LEN]);

        // ── 2. Build the ioctl command (populate the shared
        //       TsraCpGenericCmd payload; may be wrapped in
        //       TsraCpDataXferCmd below). ─────────────────────────
        let mut inner = TsraCpGenericCmd::default();
        inner.hdr.app_cmd_id = APP_CMD_ID;
        inner.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;

        // OP_TBOR routes the request through `handle_tbor_op` instead
        // of `handle_mbor_op`.
        inner.in_data.opc = OP_TBOR;
        // `command_set` (`sqe.cmd.set` on the wire) selects between
        // the legacy session flow (`Generic == 0x0`) and the new
        // Large-Data-Transfer flow (`0x1`). Firmware uses this to
        // decide whether to parse `src_data` as `metadata_with_session`.
        inner.in_data.command_set = if use_data_xfer {
            TsraCpCmdSet::DataXfer
        } else {
            TsraCpCmdSet::Generic
        };

        // Session control flags come from the TBOR request type.
        let session_ctrl = req.session_ctrl();
        inner
            .in_data
            .session_control_flags
            .set_kind(u8::from(session_ctrl));
        if let Some(sid) = req.get_session_id() {
            inner.in_data.session_id = sid;
            inner
                .in_data
                .session_control_flags
                .set_session_id_is_valid(true);
        }

        inner.in_data.src_length = req_len as u32;
        inner.in_data.src_buf = req_buf.as_ptr();
        inner.in_data.dst_length = resp_buf.len() as u32;
        inner.in_data.dst_buf = resp_buf.as_mut_ptr();

        // ── 3. Issue the ioctl ───────────────────────────────────
        // SAFETY: src/dst pointers above are valid for the duration
        // of the ioctl call; the buffers outlive `cmd`. When
        // `use_data_xfer`, oob entries must outlive the ioctl
        // too — they do: they are borrowed for the entire fn.
        let (status, ioctl_status, byte_count) = if use_data_xfer {
            let mut cmd = TsraCpDataXferCmd {
                generic_cmd: inner,
                ..Default::default()
            };
            cmd.generic_cmd.hdr.ioctl_data_size = mem::size_of::<TsraCpDataXferCmd>() as u32;
            cmd.data_xfer.buffer_count = oob.len() as u32;
            for (i, item) in oob.iter().enumerate() {
                cmd.data_xfer.buffers[i] = DataXferBuffer {
                    xfer_length: item.len as u32,
                    flags: if item.dev_write {
                        TSRA_DATA_XFER_BUF_DEV_WRITE
                    } else {
                        0
                    },
                    buffer_addr: item.addr,
                };
            }
            // SAFETY: `cmd` is a valid, initialized ioctl buffer for
            // TSRA_CTRL_PATH_DATA_XFER; the file descriptor is
            // guaranteed open for the duration of the call.
            let res = unsafe { tsra_ctrl_path_data_xfer(self.file.read().as_raw_fd(), &mut cmd) };
            if res.is_err() {
                self.map_ioctl_status_tbor(cmd.generic_cmd.out_data.ioctl_status)?;
                res.map_err(DdiError::NixError)?;
            }
            (
                cmd.generic_cmd.out_data.status,
                cmd.generic_cmd.out_data.ioctl_status,
                cmd.generic_cmd.out_data.byte_count,
            )
        } else {
            let mut cmd = inner;
            cmd.hdr.ioctl_data_size = mem::size_of::<TsraCpGenericCmd>() as u32;
            // SAFETY: `cmd` is a valid, initialized ioctl buffer for
            // the legacy generic ioctl; the file descriptor is
            // guaranteed open for the duration of the call.
            let res =
                unsafe { tsra_ctrl_cmd_generic_ioctl(self.file.read().as_raw_fd(), &mut cmd) };
            if res.is_err() {
                self.map_ioctl_status_tbor(cmd.out_data.ioctl_status)?;
                res.map_err(DdiError::NixError)?;
            }
            (
                cmd.out_data.status,
                cmd.out_data.ioctl_status,
                cmd.out_data.byte_count,
            )
        };
        let _ = ioctl_status;
        if let Some(error) = DdiError::from_tbor_completion_status(status) {
            return Err(error);
        }

        // ── 4. Decode the typed response ─────────────────────────
        // `byte_count` comes from the driver / firmware and is
        // therefore across a trust boundary — clamp it against the
        // allocated response buffer before indexing to avoid a
        // host-side panic on a bogus device value.
        let resp_len = byte_count as usize;
        if resp_len > RESP_BUF_LEN {
            return Err(DdiError::InvalidParameter);
        }
        let resp_bytes = &resp_buf[..resp_len];
        // Do not log raw response bytes: responses can carry
        // sensitive data depending on opcode.
        tracing::debug!(opcode = T::OPCODE, resp_len, "TBOR response received");

        Ok(<T::OpResp>::decode_response_for_api_rev(
            resp_bytes, api_rev,
        )?)
    }
}

/// Align AAD in place according to the following rules:
/// The AAD needs to be aligned in such a way that the
/// AAD data comes in the middle of alignment.
/// This means that a AAD size of 11 bytes will be aligned like this:
///
/// Before[Size:11]: [AB, AB, AB, AB, AB, AB, AB, AB, AB, AB, AB]
/// Buffer size after resize to  32
/// After: [00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, | 16 bytes of zeros
///         AB, AB, AB, AB, AB, AB, AB, AB, AB, AB, AB, | 11 bytes of AAD data
///         00, 00, 00, 00, 00] | 5 bytes of zeros to pad to 32B multiple
///
/// - If len % 32 == 0: do nothing
/// - Else if len % 32 <= 16: prepend 16 zeros, then pad with zeros to a 32B multiple
/// - Else: just pad with zeros to a 32B multiple
///
/// This mutates `buf` directly.
///
pub fn align_aad_in_place(buf: &mut Vec<u8>) {
    const AAD_ALIGN: usize = 32;
    let len = buf.len();
    let rem = len & (AAD_ALIGN - 1);

    if rem == 0 {
        return; // already aligned
    }

    // If original remainder <= 16, insert a 16-byte zero prefix.
    if rem <= 16 {
        buf.splice(0..0, std::iter::repeat_n(0u8, 16).take(16));
    }

    // Now pad with zeros to the next AAD_ALIGN-byte boundary based on the NEW length.
    let target = buf.len().div_ceil(AAD_ALIGN) * AAD_ALIGN;
    buf.resize(target, 0);
}

impl DdiDev for DdiNixDev {
    /// Returns the device kind.
    ///
    /// `DdiNixDev` always reports [`DdiDeviceKind::Physical`] since it
    /// wraps the real Linux device driver.
    fn device_kind(&self) -> DdiDeviceKind {
        self.device_kind
    }

    /// Execute Operation
    ///
    /// # Arguments
    /// * `req`         - Operation Request
    /// * `cookie`      - Cookie
    ///
    /// # Returns
    /// * `OpReq::Resp` - Operation response
    ///
    /// # Error
    /// * `DdiError` - Error encountered while executing the command
    fn exec_op_mbor<T: DdiOpReq>(
        &self,
        req: &T,
        _cookie: &mut Option<DdiCookie>,
    ) -> DdiResult<T::OpResp> {
        const REQ_BUF_LEN: usize = 8192;

        let (pre_encode, post_decode) = match self.device_kind {
            DdiDeviceKind::Physical => (true, true),
            _ => (false, false),
        };

        let mut req_buf = [0u8; REQ_BUF_LEN];
        let mut encoder = MborEncoder::new(&mut req_buf, pre_encode);

        req.mbor_encode(&mut encoder)
            .map_err(|_| DdiError::MborError(MborError::EncodeError))?;

        let req_buf_len = encoder.position();
        let req_buf = &req_buf[..req_buf_len];

        tracing::debug!(opcode = ?req.get_opcode(), "Request Buffer (in hex): {:02x?}", req_buf);

        let mut resp_buf = Box::<[u8; 8192]>::new([0u8; 8192]);

        let mut cmd = TsraCpGenericCmd::default();

        // extract the opcode (required) and session id
        // which is optional(depending on the opcode) from the
        // DdiOpReq structure.
        // If opcode kind is no session and session id is provided
        // error the command out
        let session_control_kind: SessionControlKind = req.get_opcode().into();
        if (session_control_kind == SessionControlKind::NoSession
            || session_control_kind == SessionControlKind::Open)
            && req.get_session_id().is_some()
        {
            return Err(DdiError::DdiStatus(DdiStatus::InvalidArg));
        }
        cmd.in_data
            .session_control_flags
            .set_kind(session_control_kind.into());

        if let Some(x) = req.get_session_id() {
            cmd.in_data.session_id = x;
            cmd.in_data
                .session_control_flags
                .set_session_id_is_valid(true);
        }

        cmd.hdr.ioctl_data_size = mem::size_of::<TsraCpGenericCmd>() as u32;
        cmd.hdr.app_cmd_id = APP_CMD_ID;
        cmd.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;

        cmd.in_data.command_set = TsraCpCmdSet::Generic;

        cmd.in_data.src_length = req_buf.len() as u32;
        cmd.in_data.src_buf = req_buf.as_ptr();
        cmd.in_data.dst_length = resp_buf.len() as u32;
        cmd.in_data.dst_buf = resp_buf.as_mut_ptr();

        // SAFETY: IOCTL call requires unsafe call. The pointers to the buffers are valid and have been checked via
        // debugging as well as code reviews.
        let resp = unsafe { tsra_ctrl_cmd_generic_ioctl(self.file.read().as_raw_fd(), &mut cmd) };

        if resp.is_err() {
            self.map_ioctl_status(cmd.out_data.ioctl_status)?;
            resp.map_err(DdiError::NixError)?;
        }

        if cmd.out_data.status != 0 {
            Err(DdiError::DdiError(cmd.out_data.status))?
        }

        let resp_len = cmd.out_data.byte_count as usize;
        tracing::debug!(opcode = ?req.get_opcode(), "Response Buffer (in hex): {:02x?}", &resp_buf[..resp_len]);

        let mut decoder = DdiDecoder::new(&resp_buf[..resp_len], true);

        let hdr = decoder
            .decode_hdr::<DdiRespHdr>()
            .map_err(|_| DdiError::MborError(MborError::DecodeError))?;

        if hdr.status != DdiStatus::Success {
            return Err(DdiError::DdiStatus(hdr.status));
        }

        let mut decoder = MborDecoder::new(&resp_buf[..resp_len], post_decode);
        let resp = <T::OpResp>::mbor_decode(&mut decoder)
            .map_err(|_| DdiError::MborError(MborError::DecodeError))?;
        Ok(resp)
    }

    /// Execute a DDI command whose body is TBOR-encoded.
    ///
    /// Mirrors [`Self::exec_op_mbor`] but:
    ///   * encodes the request via [`TborOpReq::encode_request`];
    ///   * sets the SQE opcode to `OP_TBOR` (= 2) so that the firmware
    ///     dispatches the request through its TBOR handler instead of
    ///     the legacy MBOR handler;
    ///   * decodes the response via [`TborResp::decode_response`],
    ///     which already maps embedded fw-error status into
    ///     [`DdiError::DdiError`] / [`DdiError::TborDecodeError`].
    ///
    /// The Linux kernel driver is wire-agnostic — it forwards the
    /// `opc` and `cmdset` ioctl fields verbatim into the SQE — so
    /// no driver change is required to route TBOR.
    fn exec_op_tbor<T: TborOpReq>(
        &self,
        api_rev: (u16, u16),
        req: &T,
        oob_items: Option<&[&[u8]]>,
        _cookie: &mut Option<DdiCookie>,
    ) -> DdiResult<T::OpResp> {
        let oob: Vec<OobRaw> = oob_items
            .unwrap_or(&[])
            .iter()
            .map(|item| OobRaw {
                addr: item.as_ptr(),
                len: item.len(),
                dev_write: false,
            })
            .collect();
        self.exec_tbor(api_rev, req, &oob)
    }

    /// TBOR exec path with device-writable out-of-band items:
    /// [`TborOobItem::Out`] buffers are flagged
    /// `TSRA_DATA_XFER_BUF_DEV_WRITE` so the driver maps them
    /// `DMA_FROM_DEVICE`.
    fn exec_op_tbor_oob<T: TborOpReq>(
        &self,
        api_rev: (u16, u16),
        req: &T,
        oob_items: &mut [TborOobItem<'_>],
        _cookie: &mut Option<DdiCookie>,
    ) -> DdiResult<T::OpResp> {
        let oob: Vec<OobRaw> = oob_items
            .iter_mut()
            .map(|item| OobRaw {
                dev_write: item.is_out(),
                len: item.len(),
                addr: item.dma_ptr(),
            })
            .collect();
        self.exec_tbor(api_rev, req, &oob)
    }

    fn discover(&self) -> DdiResult<DdiDeviceInfo> {
        Self::discover_with(self.pci_identity(Path::new("/sys/dev/char"))?, || {
            self.check_secure_transport()
        })
    }

    fn exec_op_tbor_secure(
        &self,
        session_id: u16,
        payload: &[u8],
        seal: DdiTransportSeal,
        oob_items: &mut [TborOobItem<'_>],
    ) -> DdiResult<(Vec<u8>, DdiTransportSeal)> {
        let oob: Vec<OobRaw> = oob_items
            .iter_mut()
            .map(|item| OobRaw {
                dev_write: item.is_out(),
                len: item.len(),
                addr: item.dma_ptr(),
            })
            .collect();
        self.exec_secure_ioctl_with(
            TSRA_TBOR_TRANSPORT_OP_SECURE,
            session_id,
            payload,
            seal,
            &oob,
            |cmd| {
                // SAFETY: cmd and the caller's input/output slices stay valid through completion.
                unsafe { tsra_ctrl_path_encrypt_decrypt_ioctl(self.file.read().as_raw_fd(), cmd) }
            },
        )
    }

    fn flush_session(&self, session_id: u16) -> DdiResult<()> {
        self.exec_secure_ioctl(
            TSRA_TBOR_TRANSPORT_OP_FLUSH_SESSION,
            session_id,
            &[],
            DdiTransportSeal::default(),
        )
        .map(|_| ())
    }

    /// Execute AES GCM operation (encryption/decryption) with slice-based buffers
    ///
    /// This is a slice-based variant that allows the caller to provide pre-allocated
    /// buffers, avoiding the extra allocation and copy overhead of the Vec-based API.
    ///
    /// # Arguments
    /// * `mode`        - Encryption or decryption
    /// * `gcm_params`  - Parameters for the operation (key ID, IV, tag, session info)
    /// * `src_buf`     - Source buffer slice to encrypt or decrypt
    /// * `dst_buf`     - Destination buffer slice to write encrypted or decrypted data
    /// * `fips_approved` - Output parameter set to indicate if operation was FIPS approved
    ///
    /// # Returns
    /// * `usize` - Number of bytes written to the destination buffer
    ///
    /// # Error
    /// * `DdiError` - Error that occurred during operation
    ///
    /// # Notes
    /// - The destination buffer must be at least as large as the source buffer
    /// - For decryption, the tag must be provided in `gcm_params`
    /// - AAD data is automatically aligned to 32-byte boundaries as required by the driver
    fn exec_op_fp_gcm_slice(
        &self,
        mode: DdiAesOp,
        gcm_params: DdiAesGcmParams,
        src_buf: &[u8],
        dst_buf: &mut [u8],
        tag: &mut Option<[u8; 16]>,
        iv: &mut Option<[u8; 12]>,
        fips_approved: &mut bool,
    ) -> Result<usize, DdiError> {
        // Note: src_buf_len == 0 is valid for GCM (AAD-only authentication)
        let src_buf_len = src_buf.len();

        // If this is a decryption operation, the tag must be provided. Return
        // early with an error if the caller did not provide a tag.
        if mode == DdiAesOp::Decrypt && gcm_params.tag.is_none() {
            Err(DdiError::DdiStatus(DdiStatus::NoTagProvided))?;
        }

        let mut cmd = TsraFpCmd::default();

        cmd.hdr.ioctl_data_size = mem::size_of::<TsraFpCmd>() as u32;
        cmd.hdr.app_cmd_id = APP_CMD_ID;
        cmd.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;

        // Extract the aad
        let aad = gcm_params.aad.unwrap_or_default();
        let aad_len = aad.len();
        // Fill in the actual aad length without padding
        cmd.in_data.xts_or_gcm.gcm.aad_data_len = aad_len as u32;

        // If the aad is not aligned to 32 bytes, pad it with zeros
        // The driver expects the aad to be aligned to 32 bytes
        let mut final_aad = aad;
        align_aad_in_place(&mut final_aad);

        cmd.in_data.xts_or_gcm.gcm.aligned_aad_data_len = final_aad.len() as u32;
        cmd.in_data.xts_or_gcm.gcm.enable_gcm_work_around = 1;

        // Create a new buffer that concatenates aad and the cleartext
        let mut new_src_buf: Vec<u8> = Vec::new();
        new_src_buf.extend(&final_aad);
        new_src_buf.extend(src_buf);

        // Validate destination buffer size
        // For zero-length input, dst_buf can be empty
        if src_buf_len > 0 && dst_buf.len() < src_buf_len {
            tracing::error!(
                "Destination buffer size ({}) is less than source buffer size ({})",
                dst_buf.len(),
                src_buf_len
            );
            Err(DdiError::InvalidParameter)?;
        }

        // Create temporary destination buffer that includes space for AAD
        // For zero-length data, dst_length matches the aligned AAD length (and may be non-zero);
        // the tag is still returned in the output structure.
        let mut temp_dest_buf: Vec<u8> = vec![0; new_src_buf.len()];

        cmd.in_data.user_buffers.src_length = new_src_buf.len() as u32;
        cmd.in_data.user_buffers.src_buf = new_src_buf.as_ptr();
        cmd.in_data.user_buffers.dst_length = temp_dest_buf.len() as u32;
        cmd.in_data.user_buffers.dst_buf = temp_dest_buf.as_mut_ptr();
        cmd.in_data.context = 0;

        if mode == DdiAesOp::Encrypt {
            cmd.in_data.opc = TSRA_FP_IOCTL_OP_TYPE_ENCRYPT;
        } else {
            cmd.in_data.opc = TSRA_FP_IOCTL_OP_TYPE_DECRYPT;
            // If this is a decryption operation, we've already handled the case
            // where a tag is not provided above, so it's safe to unwrap here.
            // Even still, we use `ok_or_else` to log and return an error if
            // this unwrap were to produce an unexpected `None`.
            cmd.in_data.xts_or_gcm.gcm.tag = gcm_params.tag.ok_or_else(|| {
                tracing::error!(
                    "Failed to unwrap tag for decryption operation despite prior validation"
                );
                DdiError::DdiStatus(DdiStatus::InternalError)
            })?;
        }

        cmd.in_data.cypher = TSRA_FP_IOCTL_AES_CYPHER_GCM; /* gcm */

        cmd.in_data.frame_type = TSRA_FP_IOCTL_FRAME_TYPE_AES; /* aes frame type */
        cmd.in_data.session_id = gcm_params.session_id;
        cmd.in_data.short_app_id = gcm_params.short_app_id;

        // fill up the fields in the ioctl buffer from the parameters
        cmd.in_data.xts_or_gcm.gcm.kid = gcm_params.key_id;
        cmd.in_data.xts_or_gcm.gcm.iv = gcm_params.iv;

        // SAFETY: IOCTL call requires unsafe call. The pointers to the buffers are valid and have been checked via
        // debugging as well as code reviews.
        let resp = unsafe { tsra_fp_ioctl_cmd_gcm(self.file.read().as_raw_fd(), &mut cmd) };

        if resp.is_err() {
            self.map_ioctl_status(cmd.out_data.ioctl_status)?;
            resp.map_err(DdiError::NixError)?;
        }

        // The driver reports the CQE status code in `device_status` and its
        // error code in `ioctl_status`.
        if let Some(err) =
            DdiError::from_fp_status(cmd.out_data.device_status, cmd.out_data.ioctl_status)
        {
            Err(err)?
        }

        // Copy the actual data (excluding AAD) to the destination buffer
        let aad_offset = final_aad.len();
        let data_len = temp_dest_buf.len().saturating_sub(aad_offset);

        // Only copy if there's actual data (not just AAD)
        if data_len > 0 {
            if data_len > dst_buf.len() {
                if mode == DdiAesOp::Encrypt {
                    tracing::error!(
                        "AES GCM Encrypt: Device output length ({}) is greater than destination buffer size ({})",
                        data_len,
                        dst_buf.len()
                    );
                    Err(DdiError::DdiStatus(DdiStatus::AesEncryptFailed))?;
                } else {
                    tracing::error!(
                        "AES GCM Decrypt: Device output length ({}) is greater than destination buffer size ({})",
                        data_len,
                        dst_buf.len()
                    );
                    Err(DdiError::DdiStatus(DdiStatus::AesDecryptFailed))?;
                }
            }

            dst_buf[..data_len].copy_from_slice(&temp_dest_buf[aad_offset..]);
        }

        // Set output parameters from device response
        *tag = Some(cmd.out_data.cmd_spec_data);
        *iv = Some(cmd.out_data.iv_from_device);
        *fips_approved = cmd.out_data.fips_approved;

        Ok(data_len)
    }

    fn exec_op_fp_gcm(
        &self,
        mode: DdiAesOp,
        gcm_params: DdiAesGcmParams,
        src_buf: Vec<u8>,
    ) -> Result<DdiAesGcmResult, DdiError> {
        let src_buf_len = src_buf.len();
        let mut dest_buf: Vec<u8> = vec![0; src_buf_len];
        let mut fips_approved = false;
        let mut tag = None;
        let mut iv = None;

        let total_size = self.exec_op_fp_gcm_slice(
            mode,
            gcm_params,
            &src_buf,
            &mut dest_buf,
            &mut tag,
            &mut iv,
            &mut fips_approved,
        )?;

        if total_size < src_buf_len {
            dest_buf.truncate(total_size);
        }

        Ok(DdiAesGcmResult {
            data: dest_buf,
            tag,
            iv,
            fips_approved,
        })
    }

    /// Execute AES XTS operation (encryption/decryption) with slice-based buffers
    ///
    /// This is a slice-based variant that allows the caller to provide pre-allocated
    /// buffers, avoiding the extra allocation and copy overhead of the Vec-based API.
    ///
    /// # Arguments
    /// * `mode`        - Encryption or decryption
    /// * `xts_params`  - Parameters for the operation (data unit length, keys, tweak, session info)
    /// * `src_buf`     - Source buffer slice to encrypt or decrypt
    /// * `dst_buf`     - Destination buffer slice to write encrypted or decrypted data
    /// * `fips_approved` - Output parameter set to indicate if operation was FIPS approved
    ///
    /// # Returns
    /// * `usize` - Number of bytes written to the destination buffer
    ///
    /// # Error
    /// * `DdiError` - Error that occurred during operation
    ///
    /// # Notes
    /// - The destination buffer must be at least as large as the source buffer
    /// - The return value indicates how many bytes were actually written
    fn exec_op_fp_xts_slice(
        &self,
        mode: DdiAesOp,
        xts_params: DdiAesXtsParams,
        src_buf: &[u8],
        dst_buf: &mut [u8],
        fips_approved: &mut bool,
    ) -> Result<usize, DdiError> {
        let src_buf_len = src_buf.len();

        // Validate input parameters
        if src_buf_len == 0 {
            return Err(DdiError::InvalidParameter);
        }

        // Validate destination buffer size
        if dst_buf.len() < src_buf_len {
            tracing::error!(
                "Destination buffer size ({}) is less than source buffer size ({})",
                dst_buf.len(),
                src_buf_len
            );
            return Err(DdiError::InvalidParameter);
        }

        let mut cmd = TsraFpCmd::default();

        cmd.hdr.ioctl_data_size = mem::size_of::<TsraFpCmd>() as u32;
        cmd.hdr.app_cmd_id = APP_CMD_ID;
        cmd.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;

        let xts_dul = xts_params.data_unit_len;
        // map the caller provided data unit length to ioctl encoding
        // If not valid size, return error
        if xts_dul == src_buf_len {
            cmd.in_data.xts_or_gcm.xts.data_unit_len = FpXtsDul::XtsDulFull as u16;
        } else {
            match xts_dul {
                512 => cmd.in_data.xts_or_gcm.xts.data_unit_len = FpXtsDul::XtsDul512 as u16,
                4096 => cmd.in_data.xts_or_gcm.xts.data_unit_len = FpXtsDul::XtsDul4k as u16,
                8192 => cmd.in_data.xts_or_gcm.xts.data_unit_len = FpXtsDul::XtsDul8k as u16,
                _ => {
                    tracing::error!(
                        "FP AES XTS: Data unit length ({}) is not valid. Src buffer size: {}",
                        xts_params.data_unit_len,
                        src_buf_len
                    );
                    Err(DdiError::InvalidParameter)?;
                }
            }
        }

        cmd.in_data.user_buffers.src_length = src_buf_len as u32;
        cmd.in_data.user_buffers.src_buf = src_buf.as_ptr();
        cmd.in_data.user_buffers.dst_length = src_buf_len as u32;
        cmd.in_data.user_buffers.dst_buf = dst_buf.as_mut_ptr();
        cmd.in_data.context = 0;

        if mode == DdiAesOp::Encrypt {
            cmd.in_data.opc = TSRA_FP_IOCTL_OP_TYPE_ENCRYPT;
        } else {
            cmd.in_data.opc = TSRA_FP_IOCTL_OP_TYPE_DECRYPT;
        }

        cmd.in_data.cypher = TSRA_FP_IOCTL_AES_CYPHER_XTS;

        cmd.in_data.frame_type = TSRA_FP_IOCTL_FRAME_TYPE_AES; /* aes frame type */
        cmd.in_data.session_id = xts_params.session_id;
        cmd.in_data.short_app_id = xts_params.short_app_id;

        cmd.in_data.xts_or_gcm.xts.key_id1 = xts_params.key_id1;
        cmd.in_data.xts_or_gcm.xts.key_id2 = xts_params.key_id2;

        cmd.in_data.xts_or_gcm.xts.tweak = xts_params.tweak;

        // SAFETY: IOCTL call requires unsafe call. The pointers to the buffers are valid and have been checked via
        // debugging as well as code reviews.
        let resp = unsafe { tsra_fp_ioctl_cmd_xts(self.file.read().as_raw_fd(), &mut cmd) };

        if resp.is_err() {
            self.map_ioctl_status(cmd.out_data.ioctl_status)?;
            resp.map_err(DdiError::NixError)?;
        }

        // The driver reports the CQE status code in `device_status` and its
        // error code in `ioctl_status`.
        if let Some(err) =
            DdiError::from_fp_status(cmd.out_data.device_status, cmd.out_data.ioctl_status)
        {
            Err(err)?
        }

        let total_size = cmd.out_data.byte_count as usize;

        if total_size > dst_buf.len() {
            if mode == DdiAesOp::Encrypt {
                tracing::error!(
                    "AES XTS Encrypt: Device output length ({}) is greater than destination buffer size ({})",
                    total_size,
                    dst_buf.len()
                );
                Err(DdiError::DdiStatus(DdiStatus::AesEncryptFailed))?;
            } else {
                tracing::error!(
                    "AES XTS Decrypt: Device output length ({}) is greater than destination buffer size ({})",
                    total_size,
                    dst_buf.len()
                );
                Err(DdiError::DdiStatus(DdiStatus::AesDecryptFailed))?;
            }
        }

        *fips_approved = cmd.out_data.fips_approved;

        Ok(total_size)
    }

    /// Execute AES Xts Operation on fast path
    ///
    /// # Arguments
    /// * `mode`        - Encryption or decryption
    /// * `xts_params`  - Parameters for the operation
    /// * `src_buf`     - User buffer for encryption or decryption
    ///
    /// # Returns
    /// * `DdiAesXtsParams` - On success
    ///
    /// # Error
    /// * `DdiError` - Error that occurred during operation
    fn exec_op_fp_xts(
        &self,
        mode: DdiAesOp,
        xts_params: DdiAesXtsParams,
        src_buf: Vec<u8>,
    ) -> Result<DdiAesXtsResult, DdiError> {
        let src_buf_len = src_buf.len();
        let mut dest_buf: Vec<u8> = vec![0; src_buf_len];
        let mut fips_approved = false;

        let total_size = self.exec_op_fp_xts_slice(
            mode,
            xts_params,
            &src_buf,
            &mut dest_buf,
            &mut fips_approved,
        )?;

        if total_size < src_buf_len {
            dest_buf.truncate(total_size);
        }

        Ok(DdiAesXtsResult {
            data: dest_buf,
            fips_approved,
        })
    }

    /// Erase the device.
    ///
    /// Issues an NVMe Subsystem Reset (NSSR) to the underlying device,
    /// which discards all keys, sessions, and other cryptographic state
    /// and returns the device to a clean, freshly-initialized state.
    ///
    /// # Returns
    /// * `Ok(())` - Successfully erased the device
    /// * `Err(DdiError)` - Error occurred while executing the command
    fn erase(&self) -> Result<(), DdiError> {
        let mut cmd = ResetDeviceData::default();

        cmd.hdr.ioctl_data_size = mem::size_of::<ResetDeviceData>() as u32;
        cmd.hdr.app_cmd_id = APP_CMD_ID;
        cmd.hdr.timeout = TSRA_IOCTL_TIMEOUT_MS;

        cmd.rst_in_data = ResetDeviceIoctlInData {
            abort_type: AbortType::AppLevelTwoNssr as u32,
            ..Default::default()
        };

        // SAFETY: IOCTL call requires unsafe call.
        let resp = unsafe { tsra_reset_device(self.file.read().as_raw_fd(), &mut cmd) };

        if resp.is_err() {
            resp.map_err(DdiError::NixError)?;
        }

        if cmd.rst_out_data.abort_sts != 0 {
            Err(DdiError::ResetDeviceError(cmd.rst_out_data.abort_sts))?
        }

        Ok(())
    }
}
