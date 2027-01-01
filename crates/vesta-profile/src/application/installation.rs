//! Validate and install SAIP application instances.
use super::*;

mod installer;
mod link;

fn process_blocks(mut blocks: &[u8], mut accept: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    while !blocks.is_empty() {
        accept(required(&mut blocks, 4)?)?;
    }
    Ok(())
}

fn restore_instance(has_callback: bool, personalization: Option<&[u8]>) -> Result<()> {
    // A committed record must still be well formed. The snapshot supplies the
    // results of these callbacks, so this path has no handle to the VM.
    if let Some(blocks) = personalization {
        if !has_callback {
            return Err(Error::RequiredRuntime);
        }
        process_blocks(blocks, |_| Ok(()))?;
    }
    Ok(())
}

// A supplied ARA-M CAP can use the standard identifiers. EA describes a
// Toolkit instance whose callbacks must be checked and run by the VM.
fn native_ara(package: &[u8], class: &[u8], aid: &[u8], mut parameters: &[u8]) -> Result<bool> {
    if package != &ARA_M_AID[..8] || class != ARA_M_AID || aid != ARA_M_AID {
        return Ok(false);
    }
    while !parameters.is_empty() {
        if crate::take(&mut parameters)?.0 == 0xea {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Identify every non-native class named by a processData field before running
/// the first instance's constructor. A missing callback discards the entire PE.
fn has_personalization(
    mut fields: &[u8],
    matches_class: impl Fn(&[u8], &[u8]) -> bool,
) -> Result<bool> {
    if fields.first() == Some(&0xa1) {
        required(&mut fields, 0xa1)?;
    }
    if !fields.is_empty() {
        let mut instances = required(&mut fields, 0xa2)?;
        while !instances.is_empty() {
            let mut instance = required(&mut instances, 0x30)?;
            let package = required(&mut instance, 0x4f)?;
            let class = required(&mut instance, 0x4f)?;
            let aid = required(&mut instance, 0x4f)?;
            if native_ara(package, class, aid, instance)? {
                continue;
            }
            while !instance.is_empty() {
                if crate::take(&mut instance)?.0 == 0x30 && matches_class(package, class) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(crate) fn install<'sd>(
    mut fields: &[u8],
    mandated: bool,
    installation: crate::Installation<'_>,
    domains: impl Iterator<Item = crate::security_domain::SecurityDomain<'sd>> + Clone,
    packages: &mut Vec<LoadPackage>,
    applets: &mut Vec<Applet>,
    mut implicit_apps: Option<&mut crate::security_domain::ImplicitApplications>,
) -> Result<Option<InstalledAra>> {
    validate_fields(fields, 0)?;
    let linker = link::Linker {
        installation,
        domains,
        mandated,
        profile_parameters: implicit_apps.is_some(),
    };
    let original_fields = fields;
    let original_packages = packages.len();
    if fields.first() == Some(&0xa1) {
        linker.load_package(required(&mut fields, 0xa1)?, packages, applets)?;
        if fields.is_empty() {
            return Ok(None);
        }
    }
    if has_personalization(original_fields, |package, class| {
        !packages.iter().any(|p| {
            p.aid == package
                && p.code
                    .modules()
                    .iter()
                    .any(|m| m.class == class && m.process_data.is_some())
        })
    })? {
        packages.truncate(original_packages);
        return Err(Error::RequiredRuntime);
    }
    let mut instances = required(&mut fields, 0xa2)?;
    if !fields.is_empty() || instances.is_empty() {
        return Err(Error::Encoding);
    }
    let mut result = None;
    while !instances.is_empty() {
        let mut instance = required(&mut instances, 0x30)?;
        let package = required(&mut instance, 0x4f)?;
        let class = required(&mut instance, 0x4f)?;
        let aid = required(&mut instance, 0x4f)?;
        if installation.mode.is_profile()
            && instance.first() != Some(&0x4f)
            && linker
                .domains
                .clone()
                .next()
                .is_some_and(|sd| sd.life_cycle != 15)
        {
            return Err(Error::DomainNotPersonalized);
        }
        if native_ara(package, class, aid, instance)? {
            if result.is_some() {
                return Err(Error::Conflict);
            }
            result = Some(linker.native_ara(instance, aid, implicit_apps.as_deref_mut())?);
            continue;
        }
        let Some(linked) = linker.link_applet(package, class, aid, instance, packages, applets)?
        else {
            continue;
        };
        let applet = linked.applet;
        match installation.mode {
            InstallMode::AdmitProfile(_) | InstallMode::Live => {
                let installer = installer::Installer {
                    session: installation.session,
                    online: matches!(installation.parameter_dap, DapPolicy::Online(_)),
                };
                installer.initialize(&applet, applets, linked.parameters, linked.process_data)?;
            }
            InstallMode::RelinkProfile | InstallMode::ReplayRecord => {
                restore_instance(applet.package.process_data.is_some(), linked.process_data)?;
            }
        }
        if applet.grant.limit() != DomainGrant::default() {
            applet.grant.settle(applet.allocated_or_reserved_memory())?;
        }
        applet.collect_objects();
        if let Some(registry) = implicit_apps
            .as_deref_mut()
            .filter(|_| linked.system_parameters)
        {
            registry.record_profile_parameter(
                aid,
                linked.channel,
                linker.domains.clone().next().map(|sd| sd.aid),
            )?;
        }
        linked.statics.get_or_init(|| applet.statics.clone());
        applets.push(applet);
    }
    Ok(result)
}
