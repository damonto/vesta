use vesta_card::Sw;
use vesta_scp::rules::authorize;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_delete_and_memory_rules_apply_to_the_effective_arguments() {
        use crate::der::wrap;
        const APP: &[u8] = &[0xf0, 1, 2, 3, 4];
        const ELF: &[u8] = &[0xf0, 5, 6, 7, 8];
        let upp = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
        let path = crate::restart_tests::database_with_upp("scp11-bf20", upp, None);
        let host = crate::runtime::Host::open(&path, None).unwrap();
        let profile = &host.card.profiles()[0];
        let actor = profile.image.security_domains().next().unwrap().aid;
        let registry = wrap(
            0xe3,
            &[
                wrap(0x8a, APP),
                wrap(0x8a, ELF),
                wrap(0xc5, &[0x80, 0x80, 0]),
            ]
            .concat(),
        );
        let limits = wrap(0xef, &[wrap(0x82, &[0, 32]), wrap(0x8e, APP)].concat());
        let encoded = [registry, limits].concat();
        let check = |ins, p1, p2, data: &[u8]| {
            authorize(
                Some(&encoded),
                profile,
                actor,
                [0x84, ins, p1, p2],
                data,
                None,
            )
        };
        let install = |elf: &[u8], app: &[u8], privileges: &[u8], ram: u8| {
            let params = wrap(0xef, &wrap(0x82, &[0, ram]));
            let mut data = Vec::new();
            for field in [elf, &[], app, privileges, params.as_slice(), &[]] {
                data.push(field.len() as u8);
                data.extend_from_slice(field);
            }
            data
        };
        let app = [APP, &[1]].concat();
        assert_eq!(check(0xe4, 0, 0, &wrap(0x4f, &app)), Ok(()));
        assert_eq!(check(0xe4, 0, 0, &wrap(0x4f, ELF)), Err(Sw::CONDITIONS));
        assert_eq!(check(0xe6, 12, 0, &install(ELF, &app, &[0x80], 32)), Ok(()));
        for invalid in [
            install(&[0xf1; 5], &app, &[0x80], 32),
            install(ELF, &[0xf1; 5], &[0x80], 32),
            install(ELF, &app, &[0x80], 33),
            install(ELF, &app, &[0x80, 0xc0, 0], 32),
        ] {
            assert_eq!(check(0xe6, 12, 0, &invalid), Err(Sw::CONDITIONS));
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
