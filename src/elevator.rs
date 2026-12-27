#![allow(non_snake_case)]

use anyhow::{Context, Result};
use windows::core::{interface, BSTR, BOOL, GUID, PCWSTR, PWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
};

const PROTECTION_LEVEL_PATH_VALIDATION: u32 = 1;

#[interface("463ABECF-410D-407F-8AF5-0DF35A005CC8")]
unsafe trait IElevator: windows::core::IUnknown {
    unsafe fn RunRecoveryCRXElevated(
        &self,
        crx_path: PCWSTR,
        browser_appid: PCWSTR,
        browser_version: PCWSTR,
        session_id: PCWSTR,
        caller_sid: PCWSTR,
        cpu_arch: PCWSTR,
        crm: PCWSTR,
        path: *mut PWSTR,
    ) -> windows::core::Result<()>;

    unsafe fn EncryptData(
        &self,
        level: u32,
        plaintext: &BSTR,
        ciphertext: *mut BSTR,
    ) -> windows::core::Result<()>;

    unsafe fn DecryptData(
        &self,
        level: u32,
        ciphertext: &BSTR,
        plaintext: *mut BSTR,
    ) -> windows::core::Result<()>;

    unsafe fn IsOSCryptAppBoundForStorageAllowed(
        &self,
        allowed: *mut BOOL,
    ) -> windows::core::Result<()>;
}

pub fn decrypt(ciphertext_b64: &str, clsid: &GUID) -> Result<String> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

        let elevator: IElevator = CoCreateInstance(clsid, None, CLSCTX_LOCAL_SERVER)
            .context("serviço de elevação indisponível (navegador fechado? versão?)")?;

        let input = BSTR::from(ciphertext_b64);
        let mut out = BSTR::new();

        elevator
            .DecryptData(PROTECTION_LEVEL_PATH_VALIDATION, &input, &mut out)
            .context("DecryptData recusou o blob")?;

        Ok(out.to_string())
    }
}