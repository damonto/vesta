use vesta_host::FactoryConfig;

pub(super) fn factory() -> FactoryConfig {
    let mut config = FactoryConfig::from(vesta_host::Eid::EXAMPLE);
    config.certification_data = Some(("1.3.6.1.4.1.32473/Reader test".into(), String::new()));
    config
}

#[cfg(target_os = "linux")]
pub(super) fn open_reader(path: &std::path::Path) -> impl vesta_host::cli_support::ReaderBackend {
    vesta_host::cli_support::into_reader(vesta_host::Card::open(path, Default::default()).unwrap())
}
