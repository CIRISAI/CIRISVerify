//! Platform-specific security checks.
//!
//! Detects compromised execution environments:
//! - Rooted Android devices
//! - Jailbroken iOS devices
//! - Emulators and virtual machines
//!
//! ## Design Philosophy
//!
//! These checks are defense-in-depth. A compromised device doesn't
//! automatically mean malicious intent, but it does mean we can't
//! trust hardware-based security guarantees.
//!
//! When a compromised device is detected:
//! - License verification still works
//! - But attestation reflects compromised status
//! - Highest autonomy tiers may be restricted

/// Check if the device is compromised (rooted/jailbroken).
///
/// Returns `true` if compromise indicators are found.
pub fn is_device_compromised() -> bool {
    #[cfg(target_os = "android")]
    {
        return is_android_rooted();
    }

    #[cfg(target_os = "ios")]
    {
        return is_ios_jailbroken();
    }

    // Desktop platforms are assumed "compromised" in the sense that
    // the user has full control. This is expected and not a problem.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        false
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        false
    }
}

/// Check if running in an emulator or virtual machine.
///
/// Returns `true` if emulator/VM indicators are found.
/// This is used for attestation reporting, not for blocking.
pub fn is_emulator() -> bool {
    #[cfg(target_os = "android")]
    {
        return is_android_emulator();
    }

    #[cfg(target_os = "ios")]
    {
        return is_ios_simulator();
    }

    // On desktop, detect VMs for attestation reporting
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        is_virtual_machine()
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        false
    }
}

/// Check if running in a SUSPICIOUS emulator that should block execution.
///
/// This distinguishes between:
/// - Mobile emulators (Android emulator, iOS simulator) → BLOCK (suspicious)
/// - Desktop VMs (KVM, VMware, cloud instances) → ALLOW (legitimate use)
///
/// Desktop VMs are legitimate deployment targets (cloud servers, dev environments).
/// Mobile emulators are suspicious because real mobile apps run on physical devices.
pub fn is_suspicious_emulator() -> bool {
    #[cfg(target_os = "android")]
    {
        return is_android_emulator();
    }

    #[cfg(target_os = "ios")]
    {
        return is_ios_simulator();
    }

    // Desktop VMs are NOT suspicious - they're legitimate deployment targets.
    // Cloud servers, dev environments, CI/CD all run in VMs.
    // The user already has full control on desktop anyway.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        false
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        false
    }
}

// =============================================================================
// Android Root Detection
// =============================================================================

/// Check if Android device is rooted.
#[cfg(target_os = "android")]
fn is_android_rooted() -> bool {
    // Method 1: Check for common root binaries
    let root_binaries = [
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
    ];

    for path in root_binaries {
        if std::path::Path::new(path).exists() {
            return true;
        }
    }

    // Method 2: Check for Magisk
    let magisk_paths = [
        "/data/adb/magisk",
        "/sbin/.magisk",
        "/cache/.disable_magisk",
        "/dev/.magisk.unblock",
    ];

    for path in magisk_paths {
        if std::path::Path::new(path).exists() {
            return true;
        }
    }

    // Method 3: Check for root management apps
    let root_apps = [
        "/data/data/com.topjohnwu.magisk",
        "/data/data/eu.chainfire.supersu",
        "/data/data/com.noshufou.android.su",
        "/data/data/com.koushikdutta.superuser",
        "/data/data/com.zachspong.temprootremovejb",
        "/data/data/com.ramdroid.appquarantine",
    ];

    for path in root_apps {
        if std::path::Path::new(path).exists() {
            return true;
        }
    }

    // Method 4: a system signed with the public test keys, which anybody can
    // sign a changed system with
    let tags = android_system_properties::AndroidSystemProperties::new().get("ro.build.tags");
    if tags.is_some_and(|t| t.contains("test-keys")) {
        return true;
    }

    // Method 5: a `su` on the path. It is looked for and not started: starting
    // it asks the person for root.
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("su").exists()))
}

/// Check if running on Android emulator.
///
/// IMPORTANT: This function must NOT false-positive on real devices.
/// Older Samsung devices (SM-J700T, etc.) have been incorrectly detected
/// as emulators due to overly broad "generic" checks.
#[cfg(target_os = "android")]
fn is_android_emulator() -> bool {
    use android_system_properties::AndroidSystemProperties;

    let props = AndroidSystemProperties::new();

    // Log key properties for debugging (only on debug builds or when tracing enabled)
    let hardware = props.get("ro.hardware").unwrap_or_default();
    let device = props.get("ro.product.device").unwrap_or_default();
    let model = props.get("ro.product.model").unwrap_or_default();
    let fingerprint = props.get("ro.build.fingerprint").unwrap_or_default();

    tracing::debug!(
        hardware = %hardware,
        device = %device,
        model = %model,
        "Android emulator detection - checking properties"
    );

    // Method 1: Check ro.build.characteristics for emulator
    // NOTE: This alone is NOT reliable! Samsung/carrier devices often include "emulator"
    // for carrier testing infrastructure (e.g., "tmo,emulator", "phone,emulator").
    // See: https://github.com/flutter/flutter/issues/10203
    // We only treat this as definitive if characteristics is EXACTLY "emulator" or
    // "default,emulator" (official Android emulator patterns).
    if let Some(chars) = props.get("ro.build.characteristics") {
        let chars_lower = chars.to_lowercase();
        // Official Android emulator patterns only
        if chars_lower == "emulator" || chars_lower == "default,emulator" {
            tracing::info!(
                characteristics = %chars,
                "Emulator detected: ro.build.characteristics is official emulator pattern"
            );
            return true;
        }
        // Log if "emulator" is present but not in official pattern (likely carrier device)
        if chars_lower.contains("emulator") {
            tracing::debug!(
                characteristics = %chars,
                "ro.build.characteristics contains 'emulator' but not official pattern - \
                 likely carrier device (Samsung/T-Mobile), not treating as emulator"
            );
        }
    }

    // Method 2: QEMU indicator (boot property)
    // ro.boot.qemu=1 is set when running under QEMU
    if let Some(qemu) = props.get("ro.boot.qemu") {
        if qemu == "1" {
            tracing::info!("Emulator detected: ro.boot.qemu=1");
            return true;
        }
    }
    if let Some(qemu) = props.get("ro.kernel.qemu") {
        if qemu == "1" {
            tracing::info!("Emulator detected: ro.kernel.qemu=1");
            return true;
        }
    }

    // Method 3: Check hardware property for QEMU/emulator hardware
    let hw_lower = hardware.to_lowercase();
    if hw_lower.contains("goldfish") || hw_lower.contains("ranchu") || hw_lower.contains("vbox86") {
        tracing::info!(hardware = %hardware, "Emulator detected: hardware matches emulator pattern");
        return true;
    }

    // Method 4: Check product device for SPECIFIC emulator patterns
    // NOTE: Do NOT check for just "generic" - real devices can have this!
    // Only check for specific emulator device names.
    let device_lower = device.to_lowercase();
    if device_lower.contains("sdk_gphone")
        || device_lower.contains("emu64")
        || device_lower == "emulator"  // Exact match only
        || device_lower.contains("vbox86")
        || device_lower.starts_with("generic_x86")
        || device_lower.starts_with("generic_arm")
    {
        tracing::info!(device = %device, "Emulator detected: device matches emulator pattern");
        return true;
    }

    // Method 5: Check product model for SPECIFIC emulator patterns
    // NOTE: Do NOT check for just "sdk" - real devices might have this in model names
    let model_lower = model.to_lowercase();
    if model_lower == "emulator"  // Exact match only
        || model_lower == "android sdk built for x86"
        || model_lower == "android sdk built for x86_64"
        || model_lower == "android sdk built for arm"
        || model_lower == "android sdk built for arm64"
    {
        tracing::info!(model = %model, "Emulator detected: model matches emulator pattern");
        return true;
    }

    // Method 6: Check build fingerprint for SPECIFIC emulator patterns
    // NOTE: Do NOT check for just "generic" - this causes false positives!
    let fp_lower = fingerprint.to_lowercase();
    if fp_lower.contains("sdk_gphone")
        || fp_lower.contains("/sdk_gphone")
        || fp_lower.contains("emulator")
    {
        tracing::info!("Emulator detected: fingerprint matches emulator pattern");
        return true;
    }

    // Method 7: Check for DEFINITIVE emulator-specific files
    // These files ONLY exist on actual QEMU emulators, never on real devices
    let definitive_emulator_files = [
        "/dev/qemu_pipe",     // QEMU virtual device pipe - never on real devices
        "/dev/goldfish_pipe", // Goldfish emulator pipe - never on real devices
    ];

    for path in definitive_emulator_files {
        if std::path::Path::new(path).exists() {
            tracing::info!(path = %path, "Emulator detected: definitive emulator file exists");
            return true;
        }
    }

    // Method 8: Check for QEMU-related files that MAY exist on carrier devices
    // Samsung/T-Mobile devices can have these for carrier testing infrastructure
    // Require corroborating QEMU indicators before treating as emulator
    let ambiguous_qemu_files = [
        "/system/bin/qemu-props", // Present on some Samsung carrier devices
        "/dev/socket/qemud",      // Present on some Samsung devices for diagnostics
    ];

    let has_qemu_runtime_indicators = props.get("ro.kernel.qemu").map_or(false, |v| v == "1")
        || props.get("ro.boot.qemu").map_or(false, |v| v == "1");

    let has_qemu_hardware = hw_lower.contains("goldfish") || hw_lower.contains("ranchu");

    for path in ambiguous_qemu_files {
        if std::path::Path::new(path).exists() {
            // Only treat as emulator if we ALSO have runtime QEMU indicators
            if has_qemu_runtime_indicators || has_qemu_hardware {
                tracing::info!(
                    path = %path,
                    has_qemu_runtime = has_qemu_runtime_indicators,
                    has_qemu_hardware = has_qemu_hardware,
                    "Emulator detected: QEMU file + corroborating indicators"
                );
                return true;
            } else {
                tracing::debug!(
                    path = %path,
                    "QEMU-related file exists but no runtime indicators - \
                     likely Samsung/carrier device, not treating as emulator"
                );
            }
        }
    }

    tracing::debug!("Not an emulator - all checks passed");
    false
}

// =============================================================================
// iOS Jailbreak Detection
// =============================================================================

/// Check if iOS device is jailbroken.
#[cfg(target_os = "ios")]
fn is_ios_jailbroken() -> bool {
    // Method 1: Check for jailbreak files
    let jailbreak_paths = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/var/cache/apt",
        "/var/lib/apt",
        "/var/lib/cydia",
        "/var/tmp/cydia.log",
        "/bin/bash",
        "/bin/sh",
        "/usr/sbin/sshd",
        "/usr/bin/sshd",
        "/usr/libexec/ssh-keysign",
        "/etc/apt",
        "/private/var/lib/apt",
        "/private/var/lib/cydia",
        "/private/var/mobile/Library/SBSettings/Themes",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries",
        "/var/mobile/Library/SBSettings/Themes",
        "/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        "/private/var/stash",
    ];

    for path in jailbreak_paths {
        if std::path::Path::new(path).exists() {
            return true;
        }
    }

    // Method 2: Check if we can write outside sandbox
    let test_path = "/private/jailbreak_test";
    if std::fs::write(test_path, "test").is_ok() {
        let _ = std::fs::remove_file(test_path);
        return true;
    }

    // Method 3: Check for symbolic links (jailbreaks often use them)
    let symlink_checks = ["/Applications", "/Library/Ringtones", "/Library/Wallpaper"];

    for path in symlink_checks {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                return true;
            }
        }
    }

    // Method 4: Check URL schemes
    // Would need UIApplication access via objc crate

    false
}

/// Check if running on iOS Simulator.
#[cfg(target_os = "ios")]
fn is_ios_simulator() -> bool {
    // Check TARGET_OS_SIMULATOR via compile-time
    cfg!(target_os = "ios") && cfg!(target_arch = "x86_64")
}

// =============================================================================
// Desktop VM Detection
// =============================================================================

/// Check if running in a virtual machine.
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn is_virtual_machine() -> bool {
    #[cfg(target_os = "linux")]
    {
        return is_linux_vm();
    }

    #[cfg(target_os = "windows")]
    {
        return is_windows_vm();
    }

    #[cfg(target_os = "macos")]
    {
        return is_macos_vm();
    }

    #[allow(unreachable_code)]
    false
}

/// Check for VM on Linux.
#[cfg(target_os = "linux")]
fn is_linux_vm() -> bool {
    use std::io::Read;

    // Method 1: Check DMI information
    let dmi_paths = [
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/board_vendor",
    ];

    let vm_indicators = [
        "VMware",
        "VirtualBox",
        "QEMU",
        "KVM",
        "Xen",
        "Microsoft Corporation", // Hyper-V
        "Parallels",
        "innotek GmbH",
    ];

    for path in dmi_paths {
        if let Ok(mut file) = std::fs::File::open(path) {
            let mut contents = String::new();
            if file.read_to_string(&mut contents).is_ok() {
                for indicator in vm_indicators {
                    if contents.contains(indicator) {
                        return true;
                    }
                }
            }
        }
    }

    // Method 2: Check CPU info for hypervisor flag
    if let Ok(mut file) = std::fs::File::open("/proc/cpuinfo") {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() && contents.contains("hypervisor") {
            return true;
        }
    }

    false
}

/// Check for VM on Windows.
#[cfg(target_os = "windows")]
fn is_windows_vm() -> bool {
    // Check for VM-specific registry keys or WMI queries
    // This would require windows-rs bindings

    // Basic check: look for VM tools processes
    // Would need psapi or similar to enumerate processes

    false
}

/// Check for VM on macOS.
#[cfg(target_os = "macos")]
fn is_macos_vm() -> bool {
    // Check sysctl for VM indicators
    if let Ok(output) = std::process::Command::new("sysctl")
        .arg("-n")
        .arg("machdep.cpu.features")
        .output()
    {
        let features = String::from_utf8_lossy(&output.stdout);
        if features.contains("VMM") {
            return true;
        }
    }

    // Check for VM-specific hardware model
    if let Ok(output) = std::process::Command::new("sysctl")
        .arg("-n")
        .arg("hw.model")
        .output()
    {
        let model = String::from_utf8_lossy(&output.stdout);
        let vm_models = ["VMware", "VirtualBox", "Parallels"];
        for vm in vm_models {
            if model.contains(vm) {
                return true;
            }
        }
    }

    false
}

// =============================================================================
// Fallback implementations for non-mobile platforms
// =============================================================================

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
fn is_android_rooted() -> bool {
    false
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
fn is_android_emulator() -> bool {
    false
}

#[cfg(not(target_os = "ios"))]
#[allow(dead_code)]
fn is_ios_jailbroken() -> bool {
    false
}

#[cfg(not(target_os = "ios"))]
#[allow(dead_code)]
fn is_ios_simulator() -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[allow(dead_code)]
fn is_virtual_machine() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_compromise_check() {
        // This test just ensures the function runs without panicking
        let _result = is_device_compromised();
    }

    #[test]
    fn test_emulator_check() {
        // This test just ensures the function runs without panicking
        let _result = is_emulator();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_vm_detection() {
        // This will correctly detect if we're in a VM
        let result = is_linux_vm();
        // We don't assert the result since tests may run in VMs
        let _ = result;
    }
}
