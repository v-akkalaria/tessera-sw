// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! DDI Implementation - TSRA Windows Device - DDI Module

#![allow(unsafe_code)]

#[cfg(windows)]
extern crate winapi;

use std::ffi::CStr;
use std::fs::OpenOptions;
use std::mem;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::ptr::null_mut;

use tsra_ddi_interface::Ddi;
use tsra_ddi_interface::DdiError;
use tsra_ddi_interface::DdiResult;
use tsra_ddi_interface::DevInfo;
use winapi::ctypes::c_void;
use winapi::shared::minwindef::DWORD;
use winapi::shared::winerror::ERROR_INSUFFICIENT_BUFFER;
use winapi::shared::winerror::ERROR_NO_MORE_ITEMS;
use winapi::um::errhandlingapi::GetLastError;
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::ioapiset::DeviceIoControl;
use winapi::um::minwinbase::OVERLAPPED;
use winapi::um::setupapi::SetupDiDestroyDeviceInfoList;
use winapi::um::setupapi::SetupDiEnumDeviceInfo;
use winapi::um::setupapi::SetupDiEnumDeviceInterfaces;
use winapi::um::setupapi::SetupDiGetClassDevsW;
use winapi::um::setupapi::SetupDiGetDeviceInterfaceDetailA;
use winapi::um::setupapi::SetupDiGetDeviceRegistryPropertyW;
use winapi::um::setupapi::DIGCF_DEVICEINTERFACE;
use winapi::um::setupapi::DIGCF_PRESENT;
use winapi::um::setupapi::HDEVINFO;
use winapi::um::setupapi::SPDRP_ADDRESS;
use winapi::um::setupapi::SPDRP_BUSNUMBER;
use winapi::um::setupapi::SPDRP_HARDWAREID;
use winapi::um::setupapi::SP_DEVICE_INTERFACE_DATA;
use winapi::um::setupapi::SP_DEVICE_INTERFACE_DETAIL_DATA_A;
use winapi::um::setupapi::SP_DEVINFO_DATA;
use winapi::um::winioctl::CTL_CODE;
use winapi::um::winioctl::FILE_DEVICE_CRYPT_PROVIDER;
use winapi::um::winioctl::FILE_READ_ACCESS;
use winapi::um::winioctl::FILE_WRITE_ACCESS;
use winapi::um::winioctl::METHOD_BUFFERED;
use winapi::um::winnt::HANDLE;
use winapi::um::winnt::REG_DWORD;
use winapi::um::winnt::REG_MULTI_SZ;
use winapi::DEFINE_GUID;

use crate::dev::DdiWinDev;
use crate::dev::TSRA_IOCTL_QUERY_DEVICE_INFO;

const MAX_MC_DEVICES_SUPPORTED: u32 = 10;

DEFINE_GUID! {GUID_MSFTMC_IFACE,
0x44a8ec43, 0x14be, 0x4fae, 0x88, 0xc4, 0xd7, 0x2b, 0x4d, 0xb0, 0xf4, 0xa0}

/// DDI Implementation - TSRA Windows Device Interface
#[derive(Default)]
pub struct DdiWin {}

/// discover_tsra_dev
///
/// Function to discover all TSRA devices in the system
/// Each TSRA device is a PCIe function (PF or VF) and a
/// FDO (Function Device Object) is installed by the TSRA
/// device driver against each such PCIe function.
///
/// Each such PCIe function's FDO exposes an interface using
/// a GUID. The GUID is referred to as GUID_MSFTMC_IFACE below
///
/// #Arguments
///    None
///
/// #Returns
/// Returns a vector of String.
/// Each entry in the vector represents an abstract link to
/// a TSRA device. This string can be passed in
/// native WIndows functions or equivalent to obtain a handle
/// to the device. Once such a handle is obtained, ioctl()
/// functions can be used to send requests and receive responses
/// from the device. Each path is discovered using SetupAPIs exposed
/// by winapi crate.
///
/// Each entry in this vector is unique and represents an instance
/// of a TSRA device
///
/// This vector can be zero in length. Zero implies there are no TSRA
/// devices in the system (It is possible there are TSRA devices
/// plugged in but no device driver is installed or the device has been
/// disabled or the device is in some error state
/// )
fn discover_tsra_dev() -> Vec<String> {
    let u1 = mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
    let u2 = mem::size_of::<SP_DEVINFO_DATA>() as u32;
    let mut dev_vec = Vec::new();

    let mut did = SP_DEVICE_INTERFACE_DATA {
        cbSize: u1,
        InterfaceClassGuid: GUID_MSFTMC_IFACE,
        Flags: 0,
        Reserved: 0,
    };

    let mut dd = SP_DEVINFO_DATA {
        cbSize: u2,
        ClassGuid: GUID_MSFTMC_IFACE,
        DevInst: 0,
        Reserved: 0,
    };

    let num_mc_devices: u32 = MAX_MC_DEVICES_SUPPORTED;

    // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
    // debugging as well as code reviews.
    let h_di = unsafe {
        SetupDiGetClassDevsW(
            &GUID_MSFTMC_IFACE,
            null_mut(),
            null_mut(),
            DIGCF_DEVICEINTERFACE | DIGCF_PRESENT,
        )
    };

    if h_di != INVALID_HANDLE_VALUE {
        for mc_index in 0..num_mc_devices {
            // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
            // debugging as well as code reviews.
            let b_ret = unsafe {
                SetupDiEnumDeviceInterfaces(
                    h_di,
                    null_mut(),
                    &GUID_MSFTMC_IFACE,
                    mc_index,
                    &mut did,
                )
            };

            if b_ret == 0 {
                break;
            }

            let mut size: u32 = 0;
            let u3 = mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_A>() as u32;
            let _dev_intf_detail_data = SP_DEVICE_INTERFACE_DETAIL_DATA_A {
                cbSize: u3,
                DevicePath: [0],
            };

            // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
            // debugging as well as code reviews.
            let mut b_ret = unsafe {
                SetupDiGetDeviceInterfaceDetailA(
                    h_di,
                    &mut did,
                    null_mut(),
                    0,
                    &mut size,
                    null_mut(),
                )
            };

            if b_ret == 0 {
                // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
                // debugging as well as code reviews.
                let win_error = unsafe { GetLastError() };
                if win_error == ERROR_NO_MORE_ITEMS {
                    break;
                }

                let di_arr = vec![0i8; size as usize];

                let p = di_arr.as_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_A;
                // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
                // debugging as well as code reviews.
                unsafe {
                    (*p).cbSize = u3;
                    b_ret = SetupDiGetDeviceInterfaceDetailA(
                        h_di, &mut did, p, size, &mut size, &mut dd,
                    );
                }

                if b_ret == 0 {
                    break;
                }

                // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
                // debugging as well as code reviews.
                let c_str: &CStr = unsafe { CStr::from_ptr(&(*p).DevicePath[0]) };

                if let Ok(dev_str) = c_str.to_str() {
                    dev_vec.push(String::from(dev_str));
                }
            }
        }
    }
    dev_vec
}

#[repr(C)]
pub(crate) struct TsraCpGetDeviceInfoIoctlOutData {
    argsz: u32,
    ctrl_id: u16,
    pub(crate) pci_info: [u8; 33],
    serial_number: [u8; 33],
    model_num: [u8; 5],
    fw_rev: [u8; 33],
    driver_rev: [u8; 16],
    reserved: [u8; 17],
    entropy_data: [u8; 32],
    hot_patch_reserved: [usize; 16],
}

impl Default for TsraCpGetDeviceInfoIoctlOutData {
    fn default() -> Self {
        TsraCpGetDeviceInfoIoctlOutData {
            argsz: mem::size_of::<TsraCpGetDeviceInfoIoctlOutData>() as u32,
            ctrl_id: 0,
            pci_info: [0u8; 33],
            serial_number: [0u8; 33],
            model_num: [0u8; 5],
            fw_rev: [0u8; 33],
            driver_rev: [0u8; 16],
            reserved: [0u8; 17],
            entropy_data: [0u8; 32],
            hot_patch_reserved: [0usize; 16],
        }
    }
}

struct DeviceInfoSet(HDEVINFO);

impl Drop for DeviceInfoSet {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the successful SetupDiGetClassDevsW result.
        if unsafe { SetupDiDestroyDeviceInfoList(self.0) } == 0 {
            // SAFETY: read the error immediately after the failed API call.
            let error = unsafe { GetLastError() };
            tracing::warn!(error, "SetupDiDestroyDeviceInfoList failed");
        }
    }
}

fn pci_location(pci_info: &[u8]) -> DdiResult<(u32, u32, u32)> {
    let end = pci_info
        .iter()
        .position(|&b| b == 0)
        .ok_or(DdiError::DeviceInfoIoctlInvalidData)?;
    let text =
        std::str::from_utf8(&pci_info[..end]).map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;
    let parts: Vec<_> = text.split(':').collect();
    let ["MCR", bus, device, function] = parts.as_slice() else {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    };
    let parse = |value: &str| {
        value
            .parse::<u32>()
            .map_err(|_| DdiError::DeviceInfoIoctlInvalidData)
    };
    let location = (parse(bus)?, parse(device)?, parse(function)?);
    if location.0 > 255 || location.1 > 31 || location.2 > 7 {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    }
    Ok(location)
}

fn pci_ids(hardware_ids: &[u8]) -> DdiResult<(u16, u16)> {
    if hardware_ids.len() < 4
        || !hardware_ids.len().is_multiple_of(2)
        || !hardware_ids.ends_with(&[0; 4])
    {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    }
    let words: Vec<_> = hardware_ids
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&word| word != 0)
        .collect();
    let first = String::from_utf16(&words)
        .map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?
        .to_ascii_uppercase();
    let mut parts = first.split('&');
    let vendor = parts.next().and_then(|part| part.strip_prefix("PCI\\VEN_"));
    let device = parts.next().and_then(|part| part.strip_prefix("DEV_"));
    let parse = |value: Option<&str>| {
        value
            .filter(|value| value.len() == 4)
            .and_then(|value| u16::from_str_radix(value, 16).ok())
            .ok_or(DdiError::DeviceInfoIoctlInvalidData)
    };
    Ok((parse(vendor)?, parse(device)?))
}

fn device_property(
    devices: &DeviceInfoSet,
    device: &mut SP_DEVINFO_DATA,
    property: u32,
) -> DdiResult<(u32, Vec<u8>)> {
    let mut kind = 0;
    let mut size = 0;
    // SAFETY: the live device-info set and caller-owned output fields are valid.
    let result = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            devices.0,
            device,
            property,
            &mut kind,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if result == 0 {
        // SAFETY: read the error immediately after the failed API call.
        let error = unsafe { GetLastError() };
        if error != ERROR_INSUFFICIENT_BUFFER {
            return Err(DdiError::WinError(error));
        }
    }
    if size == 0 || size > 65536 {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    }
    let mut bytes = vec![0; size as usize];
    // SAFETY: bytes is a writable buffer of the size passed to SetupAPI.
    let result = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            devices.0,
            device,
            property,
            &mut kind,
            bytes.as_mut_ptr(),
            size,
            &mut size,
        )
    };
    if result == 0 {
        // SAFETY: read the error immediately after the failed API call.
        return Err(DdiError::WinError(unsafe { GetLastError() }));
    }
    if size as usize > bytes.len() {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    }
    bytes.truncate(size as usize);
    Ok((kind, bytes))
}

fn device_dword(
    devices: &DeviceInfoSet,
    device: &mut SP_DEVINFO_DATA,
    property: u32,
) -> DdiResult<u32> {
    let (kind, bytes) = device_property(devices, device, property)?;
    if kind != REG_DWORD {
        return Err(DdiError::DeviceInfoIoctlInvalidData);
    }
    let bytes = bytes
        .try_into()
        .map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(crate) fn pci_identity(pci_info: &[u8]) -> DdiResult<(u16, u16)> {
    let location = pci_location(pci_info)?;
    // SAFETY: the device-interface GUID is valid; optional parameters are null.
    let devices = unsafe {
        SetupDiGetClassDevsW(
            &GUID_MSFTMC_IFACE,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_DEVICEINTERFACE | DIGCF_PRESENT,
        )
    };
    if devices == INVALID_HANDLE_VALUE {
        // SAFETY: read the error immediately after the failed API call.
        return Err(DdiError::WinError(unsafe { GetLastError() }));
    }
    let devices = DeviceInfoSet(devices);
    let mut identity = None;
    for index in 0.. {
        // SAFETY: SP_DEVINFO_DATA is a C structure with a valid all-zero state.
        let mut device: SP_DEVINFO_DATA = unsafe { mem::zeroed() };
        device.cbSize = mem::size_of::<SP_DEVINFO_DATA>() as u32;
        // SAFETY: devices owns a live set and device has the required cbSize.
        if unsafe { SetupDiEnumDeviceInfo(devices.0, index, &mut device) } == 0 {
            // SAFETY: read the error immediately after the failed API call.
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(DdiError::WinError(error));
        }
        let bus = device_dword(&devices, &mut device, SPDRP_BUSNUMBER)?;
        let address = device_dword(&devices, &mut device, SPDRP_ADDRESS)?;
        if (bus, address >> 16, address & 0xffff) != location {
            continue;
        }
        if identity.is_some() {
            tracing::warn!("Ambiguous PCI location during device discovery");
            return Err(DdiError::DeviceInfoIoctlInvalidData);
        }
        let (kind, bytes) = device_property(&devices, &mut device, SPDRP_HARDWAREID)?;
        if kind != REG_MULTI_SZ {
            return Err(DdiError::DeviceInfoIoctlInvalidData);
        }
        identity = Some(pci_ids(&bytes)?);
    }
    identity.ok_or_else(|| {
        tracing::warn!(
            ?location,
            "No matching present PCI device for the open handle"
        );
        DdiError::DeviceNotFound
    })
}

///
/// query_device_info
/// Returns a DevInfo structure that has the following
/// information about the device
/// # Returns
/// * Option<DevInfo> Information about the device
fn query_device_info(path: &str) -> DdiResult<DevInfo> {
    let ioctl_code: DWORD = CTL_CODE(
        FILE_DEVICE_CRYPT_PROVIDER,
        TSRA_IOCTL_QUERY_DEVICE_INFO,
        METHOD_BUFFERED,
        FILE_READ_ACCESS | FILE_WRITE_ACCESS,
    );
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(Path::new(path))
        .map_err(DdiError::IoError)?;

    let h_device: HANDLE = file.as_raw_handle() as HANDLE;
    let null_ptr: *mut c_void = ptr::null_mut();
    let ioctl_out_buffer = TsraCpGetDeviceInfoIoctlOutData::default();
    let out_ptr = ptr::addr_of!(ioctl_out_buffer);
    let mut bytes_returned: DWORD = 0;
    let overlapped_ptr: *const u8 = std::ptr::null();
    // SAFETY: WINAPI call requires unsafe call. The pointers to the buffers are valid and have been checked via
    // debugging as well as code reviews.
    // This ioctl takes no input buffer and must provide an output
    // buffer
    let ioctl_ret = unsafe {
        DeviceIoControl(
            h_device,
            ioctl_code,
            null_ptr,
            0,
            out_ptr as *mut c_void,
            mem::size_of::<TsraCpGetDeviceInfoIoctlOutData>() as DWORD,
            &mut bytes_returned as *mut u32,
            overlapped_ptr as *mut OVERLAPPED,
        )
    };

    if ioctl_ret == 0 {
        // Safety: This is unsafe because of the call to
        // system routine DeviceIoControl
        let win_error = unsafe { GetLastError() };
        Err(DdiError::WinError(win_error))?
    } else {
        // Ioctl passed and we have valid data
        // convert the byte array for each of the relevant fields to
        // String
        // DevInfo only contains driver version, firmware version and
        // hardware version( serial number)
        // Meaningful to do validation on driver version

        let byte_vec = ioctl_out_buffer.driver_rev.to_vec();

        let driver_ver =
            String::from_utf8(byte_vec).map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;

        let byte_vec = ioctl_out_buffer.fw_rev.to_vec();

        let firmware_ver =
            String::from_utf8(byte_vec).map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;

        let byte_vec = ioctl_out_buffer.serial_number.to_vec();

        let hardware_ver =
            String::from_utf8(byte_vec).map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;

        let byte_vec = ioctl_out_buffer.pci_info.to_vec();

        let pci_info =
            String::from_utf8(byte_vec).map_err(|_| DdiError::DeviceInfoIoctlInvalidData)?;

        let entropy_data = ioctl_out_buffer.entropy_data.to_vec();

        Ok(DevInfo {
            path: path.to_owned(),
            driver_ver,
            firmware_ver,
            hardware_ver,
            pci_info,
            entropy_data,
        })
    }
}

impl Ddi for DdiWin {
    type Dev = DdiWinDev;

    /// Returns the HSM device information list
    ///
    /// # Returns
    /// * `Vec<DevInfo>` - HSM device information list
    fn dev_info_list(&self) -> Vec<DevInfo> {
        let dev_path_list = discover_tsra_dev();
        let mut devs = Vec::new();

        for dev in dev_path_list.iter() {
            let path = String::from(dev);
            let dev_info = query_device_info(path.as_str());
            match dev_info {
                Ok(v) => devs.push(v),
                // If querying a specific device's info fails, show a warning,
                // but do not return an error. The device info will not be added
                // to the returned vector (`devs`)
                Err(e) => tracing::warn!("Device Info error: {:?}", e),
            }
        }

        // Log a success message and a list of all devices
        tracing::debug!(size = devs.len(), "Got DdiWin device info list");
        for (i, dev) in devs.iter().enumerate() {
            tracing::debug!(index = i, path = ?dev.path);
        }
        tracing::trace!(devs = ?devs);

        devs
    }

    /// Open HSM device
    ///
    /// # Arguments
    /// `path` - Device path
    ///
    /// # Returns
    /// `Self::Dev` - HSM Device
    ///
    /// # Error
    /// * `DdiError` - Error encountered while opening the device
    fn open_dev(&self, path: &str) -> DdiResult<Self::Dev> {
        DdiWinDev::open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_parses_the_existing_driver_pci_location() {
        assert_eq!(
            pci_location(b"MCR:0:4:0\0").expect("PCI location"),
            (0, 4, 0)
        );
        for invalid in [
            &b"MCR:0:4:0"[..],
            &b"MCR:0:4\0"[..],
            &b"MCR:256:4:0\0"[..],
            &b"MCR:0:32:0\0"[..],
            &b"MCR:0:4:8\0"[..],
            &b"MCR:0:4:0:1\0"[..],
            &b"MCR:x:4:0\0"[..],
            &b"0:4:0\0"[..],
        ] {
            assert!(matches!(
                pci_location(invalid),
                Err(DdiError::DeviceInfoIoctlInvalidData)
            ));
        }
    }

    #[test]
    fn discovery_parses_pci_hardware_ids_without_guessing_a_model() {
        let multi_sz = |text: &str| -> Vec<u8> {
            text.encode_utf16()
                .chain([0, 0])
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        for (text, expected) in [
            (
                "PCI\\VEN_1414&DEV_C003&SUBSYS_00000000&REV_01",
                (0x1414, 0xc003),
            ),
            ("pci\\ven_1414&dev_c008", (0x1414, 0xc008)),
            ("PCI\\VEN_1234&DEV_5678", (0x1234, 0x5678)),
        ] {
            assert_eq!(pci_ids(&multi_sz(text)).expect("PCI identity"), expected);
        }
        for invalid in [
            "",
            "USB\\VEN_1414&DEV_C008",
            "PCI\\VEN_1414&DEV_C00",
            "PCI\\VEN_1414&DEV_ZZZZ",
            "PCI\\VEN_1414",
        ] {
            assert!(matches!(
                pci_ids(&multi_sz(invalid)),
                Err(DdiError::DeviceInfoIoctlInvalidData)
            ));
        }
        let mut truncated = multi_sz("PCI\\VEN_1414&DEV_C008");
        truncated.pop();
        assert!(matches!(
            pci_ids(&truncated),
            Err(DdiError::DeviceInfoIoctlInvalidData)
        ));
    }
}
