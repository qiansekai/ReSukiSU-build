use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::{
    android::{ksucalls, sepolicy, uapi, utils::ensure_dir_exists},
    defs,
};

const APP_PROFILE_VERSION: u32 = 4;
const APP_PROFILE_SIZE: usize = 784;
// Byte offsets inside the 784-byte `struct app_profile` (uapi/app_profile.h, verified
// against real allowlist records): version|key[256]|curr_uid|allow_su|pad|union{...}.
const OFF_VER: usize = 0;
const OFF_KEY: usize = 4;
const OFF_CURR_UID: usize = 260;
const OFF_ALLOW_SU: usize = 264;
const OFF_RP_USE_DEFAULT: usize = 272;
const OFF_RP_UID: usize = 536;
const OFF_RP_GID: usize = 540;
const OFF_RP_DOMAIN: usize = 704;
const OFF_RP_NAMESPACE: usize = 768;
const OFF_RP_FLAGS: usize = 776;

fn resolve_uid(target: &str) -> Result<(String, u32)> {
    let list = std::fs::read_to_string("/data/system/packages.list")
        .context("failed to read /data/system/packages.list (run as root)")?;
    if let Ok(uid) = target.parse::<u32>() {
        for line in list.lines() {
            let mut it = line.split_whitespace();
            if let (Some(name), Some(value)) = (it.next(), it.next())
                && value.parse::<u32>().ok() == Some(uid)
            {
                return Ok((name.to_owned(), uid));
            }
        }
        bail!("no package found for uid {uid}");
    }
    for line in list.lines() {
        let mut it = line.split_whitespace();
        if let (Some(name), Some(value)) = (it.next(), it.next())
            && name == target
        {
            let uid = value
                .parse::<u32>()
                .context("invalid uid in packages.list")?;
            return Ok((target.to_owned(), uid));
        }
    }
    bail!("package not found: {target}");
}

/// Grant (or revoke with `deny`) root for an app immediately via the kernel SET_APP_PROFILE
/// ioctl. Takes effect at once and the kernel persists it to /data/adb/ksu/.allowlist.
pub fn allow(target: String, deny: bool) -> Result<()> {
    let (pkg, uid) = resolve_uid(&target)?;
    if std::mem::size_of::<uapi::app_profile>() != APP_PROFILE_SIZE {
        bail!(
            "unexpected app_profile size {}",
            std::mem::size_of::<uapi::app_profile>()
        );
    }
    let mut cmd = uapi::ksu_set_app_profile_cmd {
        profile: unsafe { std::mem::zeroed() },
    };
    unsafe {
        let p = &mut cmd.profile as *mut uapi::app_profile as *mut u8;
        *(p.add(OFF_VER) as *mut u32) = APP_PROFILE_VERSION;
        let key = pkg.as_bytes();
        std::ptr::copy_nonoverlapping(key.as_ptr(), p.add(OFF_KEY), key.len().min(255));
        *(p.add(OFF_CURR_UID) as *mut i32) = uid as i32;
        *p.add(OFF_ALLOW_SU) = u8::from(!deny);
        if !deny {
            *p.add(OFF_RP_USE_DEFAULT) = 1;
            *(p.add(OFF_RP_UID) as *mut i32) = 0;
            *(p.add(OFF_RP_GID) as *mut i32) = 0;
            let domain = b"u:r:ksu:s0\0";
            std::ptr::copy_nonoverlapping(domain.as_ptr(), p.add(OFF_RP_DOMAIN), domain.len());
            *(p.add(OFF_RP_NAMESPACE) as *mut i32) = 0;
            *(p.add(OFF_RP_FLAGS) as *mut u64) = 1;
        }
    }
    // SET_APP_PROFILE is gated by `only_manager` in the kernel: it checks whether the
    // caller's real uid is a registered manager appid. When invoked as root, temporarily
    // switch the real/effective uid to the manager uid for the ioctl, then restore root.
    let switched = unsafe { libc::getuid() } == 0;
    if switched {
        let manager_uid = ksucalls::get_manager_appid()?;
        if manager_uid == 0 {
            bail!("manager app is not registered with the kernel");
        }
        if unsafe { libc::setresuid(manager_uid, manager_uid, 0) } != 0 {
            bail!(
                "setresuid to manager uid {manager_uid} failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    let result = ksucalls::set_app_profile(&mut cmd);
    if switched {
        unsafe { libc::setresuid(0, 0, 0) };
    }
    result?;
    println!(
        "{} {} (uid {})",
        if deny {
            "revoked root for"
        } else {
            "granted root for"
        },
        pkg,
        uid
    );
    Ok(())
}

pub fn set_sepolicy(pkg: String, policy: String) -> Result<()> {
    ensure_dir_exists(defs::PROFILE_SELINUX_DIR)?;
    let policy_file = Path::new(defs::PROFILE_SELINUX_DIR).join(pkg);
    std::fs::write(&policy_file, policy)?;
    sepolicy::apply_file(&policy_file)?;
    Ok(())
}

pub fn get_sepolicy(pkg: String) -> Result<()> {
    let policy_file = Path::new(defs::PROFILE_SELINUX_DIR).join(pkg);
    let policy = std::fs::read_to_string(policy_file)?;
    println!("{policy}");
    Ok(())
}

// ksud doesn't guarteen the correctness of template, it just save
pub fn set_template(id: String, template: String) -> Result<()> {
    ensure_dir_exists(defs::PROFILE_TEMPLATE_DIR)?;
    let template_file = Path::new(defs::PROFILE_TEMPLATE_DIR).join(id);
    std::fs::write(template_file, template)?;
    Ok(())
}

pub fn get_template(id: String) -> Result<()> {
    let template_file = Path::new(defs::PROFILE_TEMPLATE_DIR).join(id);
    let template = std::fs::read_to_string(template_file)?;
    println!("{template}");
    Ok(())
}

pub fn delete_template(id: String) -> Result<()> {
    let template_file = Path::new(defs::PROFILE_TEMPLATE_DIR).join(id);
    std::fs::remove_file(template_file)?;
    Ok(())
}

fn parse_template_name(template: &str, locale: Option<&str>) -> Result<String> {
    // Older manager versions accidentally appended a single quote when saving
    // templates. Keep those existing templates readable while new writes are
    // fixed on the manager side.
    let template = template.trim();
    let template = template.strip_suffix('\'').unwrap_or(template);
    let template: serde_json::Value = serde_json::from_str(template)?;
    let fallback = template
        .get("name")
        .and_then(serde_json::Value::as_str)
        .context("template name is missing or is not a string")?;

    let Some(locale) = locale.filter(|locale| !locale.is_empty()) else {
        return Ok(fallback.to_owned());
    };
    let language = locale.split('_').next().unwrap_or(locale);
    let localized_name = template
        .get("locales")
        .and_then(serde_json::Value::as_object)
        .and_then(|locales| locales.get(locale).or_else(|| locales.get(language)))
        .and_then(|localized| localized.get("name"))
        .and_then(serde_json::Value::as_str);

    Ok(localized_name.unwrap_or(fallback).to_owned())
}

#[cfg(test)]
mod tests {
    use super::parse_template_name;

    #[test]
    fn parses_template_name() {
        assert_eq!(
            parse_template_name(r#"{"id":"adb","name":"Adb"}"#, None).unwrap(),
            "Adb"
        );
    }

    #[test]
    fn parses_localized_template_name() {
        let template = r#"{
            "id":"adb",
            "name":"Adb",
            "locales":{
                "bn":{"name":"এডিবি"},
                "zh_CN":{"name":"Adb 模版"}
            }
        }"#;

        assert_eq!(
            parse_template_name(template, Some("zh_CN")).unwrap(),
            "Adb 模版"
        );
        assert_eq!(
            parse_template_name(template, Some("bn_BD")).unwrap(),
            "এডিবি"
        );
        assert_eq!(parse_template_name(template, Some("ja_JP")).unwrap(), "Adb");
    }

    #[test]
    fn parses_template_name_with_legacy_trailing_quote() {
        assert_eq!(
            parse_template_name(r#"{"id":"adb","name":"Adb"}'"#, None).unwrap(),
            "Adb"
        );
    }
}

pub fn list_templates(name: bool, locale: Option<&str>) -> Result<()> {
    let templates = std::fs::read_dir(defs::PROFILE_TEMPLATE_DIR);
    let Ok(templates) = templates else {
        return Ok(());
    };
    for template in templates {
        let template = template?;
        if name {
            let path = template.path();
            let template = match std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))
                .and_then(|template| parse_template_name(&template, locale))
            {
                Ok(template) => template,
                Err(error) => {
                    log::warn!(
                        "failed to read template name from {}: {error}",
                        path.display()
                    );
                    continue;
                }
            };
            println!("{template}");
        } else if let Some(template) = template.file_name().to_str() {
            println!("{template}");
        }
    }
    Ok(())
}

pub fn apply_sepolies() -> Result<()> {
    let path = Path::new(defs::PROFILE_SELINUX_DIR);
    if !path.exists() {
        log::info!("profile sepolicy dir not exists.");
        return Ok(());
    }

    let sepolicies =
        std::fs::read_dir(path).with_context(|| "profile sepolicy dir open failed.".to_string())?;
    for sepolicy in sepolicies {
        let Ok(sepolicy) = sepolicy else {
            log::info!("profile sepolicy dir read failed.");
            continue;
        };
        let sepolicy = sepolicy.path();
        if sepolicy::apply_file(&sepolicy).is_ok() {
            log::info!("profile sepolicy applied: {}", sepolicy.display());
        } else {
            log::info!("profile sepolicy apply failed: {}", sepolicy.display());
        }
    }
    Ok(())
}
