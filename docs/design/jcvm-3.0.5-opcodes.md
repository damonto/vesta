# Java Card VM 3.0.5 opcode coverage

The recorded integration run dispatched 185 opcode encodings across 109 instruction descriptions. Find an encoding below to locate its chapter 7 clause and the test that exercised it. The encoding numbers follow Table 8-1 of the Java Card Classic 3.0.5 VM specification.

Instrumentation recorded the first dispatch of each opcode in each single-threaded test process. Installation, initialization and APDU processing all contributed hits. For method-level evidence, see the [API inventory](jcvm-api-coverage.md).

## Constants

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x00 | `nop` | §7.5.72 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x01 | `aconst_null` | §7.5.3 | [library_super_calls_and_virtual_overrides_survive_reopen](../../crates/vesta-profile/tests/static_fields.rs#L650) |
| 0x02 | `sconst_m1` | §7.5.87 | [stripped_array_bindings_preserve_aliases_and_null_across_instances](../../crates/vesta-profile/tests/static_fields.rs#L1376) |
| 0x03 | `sconst_0` | §7.5.87 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x04 | `sconst_1` | §7.5.87 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x05 | `sconst_2` | §7.5.87 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x06 | `sconst_3` | §7.5.87 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x07 | `sconst_4` | §7.5.87 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x08 | `sconst_5` | §7.5.87 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x09 | `iconst_m1` | §7.5.33 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x0A | `iconst_0` | §7.5.33 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x0B | `iconst_1` | §7.5.33 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x0C | `iconst_2` | §7.5.33 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x0D | `iconst_3` | §7.5.33 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x0E | `iconst_4` | §7.5.33 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x0F | `iconst_5` | §7.5.33 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x10 | `bspush` | §7.5.15 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x11 | `sspush` | §7.5.102 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x12 | `bipush` | §7.5.14 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x13 | `sipush` | §7.5.91 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x14 | `iipush` | §7.5.47 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |

## Local variables and arrays

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x15 | `aload` | §7.5.4 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x16 | `sload` | §7.5.92 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x17 | `iload` | §7.5.48 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x18 | `aload_0` | §7.5.5 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x19 | `aload_1` | §7.5.5 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x1A | `aload_2` | §7.5.5 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x1B | `aload_3` | §7.5.5 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x1C | `sload_0` | §7.5.93 | [protected_library_statics_require_a_subclass_caller](../../crates/vesta-profile/tests/static_fields.rs#L797) |
| 0x1D | `sload_1` | §7.5.93 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x1E | `sload_2` | §7.5.93 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x1F | `sload_3` | §7.5.93 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x20 | `iload_0` | §7.5.49 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x21 | `iload_1` | §7.5.49 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x22 | `iload_2` | §7.5.49 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x23 | `iload_3` | §7.5.49 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x24 | `aaload` | §7.5.1 | [maximum_array_lengths_and_last_elements_survive_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1230) |
| 0x25 | `baload` | §7.5.12 | [boolean_arrays_keep_identity_and_follow_lifetime_and_transaction_rules](../../crates/vesta-profile/tests/boolean_array.rs#L32) |
| 0x26 | `saload` | §7.5.84 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x27 | `iaload` | §7.5.29 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x28 | `astore` | §7.5.9 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x29 | `sstore` | §7.5.103 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x2A | `istore` | §7.5.63 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x2B | `astore_0` | §7.5.10 | [uicc_platform_scratch_is_global_and_outlives_transaction_abort](../../crates/vesta-card/tests/extended_apdu.rs#L1071) |
| 0x2C | `astore_1` | §7.5.10 | [applet_observes_command_headers_and_empty_sends](../../crates/vesta-card/tests/applet_lifecycle.rs#L516) |
| 0x2D | `astore_2` | §7.5.10 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x2E | `astore_3` | §7.5.10 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x2F | `sstore_0` | §7.5.104 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x30 | `sstore_1` | §7.5.104 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x31 | `sstore_2` | §7.5.104 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x32 | `sstore_3` | §7.5.104 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x33 | `istore_0` | §7.5.64 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x34 | `istore_1` | §7.5.64 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x35 | `istore_2` | §7.5.64 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x36 | `istore_3` | §7.5.64 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x37 | `aastore` | §7.5.2 | [maximum_array_lengths_and_last_elements_survive_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1230) |
| 0x38 | `bastore` | §7.5.13 | [boolean_arrays_keep_identity_and_follow_lifetime_and_transaction_rules](../../crates/vesta-profile/tests/boolean_array.rs#L32) |
| 0x39 | `sastore` | §7.5.86 | [descriptorless_arrays_use_their_initialization_types_across_instances](../../crates/vesta-profile/tests/static_fields.rs#L774) |
| 0x3A | `iastore` | §7.5.31 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |

## Operand stack

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x3B | `pop` | §7.5.73 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x3C | `pop2` | §7.5.74 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x3D | `dup` | §7.5.17 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x3E | `dup2` | §7.5.19 | [descriptorless_arrays_use_their_initialization_types_across_instances](../../crates/vesta-profile/tests/static_fields.rs#L774) |
| 0x3F | `dup_x` | §7.5.18 | [virtual_tables_support_128_public_and_128_package_method_slots](../../crates/vesta-profile/tests/static_fields.rs#L1350) |
| 0x40 | `swap_x` | §7.5.108 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |

## Arithmetic and conversions

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x41 | `sadd` | §7.5.83 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x42 | `iadd` | §7.5.28 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x43 | `ssub` | §7.5.105 | [maximum_array_lengths_and_last_elements_survive_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1230) |
| 0x44 | `isub` | §7.5.65 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x45 | `smul` | §7.5.95 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x46 | `imul` | §7.5.51 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x47 | `sdiv` | §7.5.88 | [aes_key_applet_supports_all_key_sizes_and_storage_types](../../crates/vesta-card/tests/extended_apdu.rs#L989) |
| 0x48 | `idiv` | §7.5.34 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x49 | `srem` | §7.5.98 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x4A | `irem` | §7.5.59 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x4B | `sneg` | §7.5.96 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x4C | `ineg` | §7.5.52 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x4D | `sshl` | §7.5.100 | [first_apdu_after_atr_triggers_once_before_terminal_profile](../../crates/vesta-card/tests/applet_lifecycle.rs#L451) |
| 0x4E | `ishl` | §7.5.61 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x4F | `sshr` | §7.5.101 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x50 | `ishr` | §7.5.62 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x51 | `sushr` | §7.5.107 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x52 | `iushr` | §7.5.67 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x53 | `sand` | §7.5.85 | [admin_file_view_keeps_ordinary_and_administrative_permissions_independent](../../crates/vesta-card/tests/applet_lifecycle.rs#L770) |
| 0x54 | `iand` | §7.5.30 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x55 | `sor` | §7.5.97 | [admin_file_view_keeps_ordinary_and_administrative_permissions_independent](../../crates/vesta-card/tests/applet_lifecycle.rs#L770) |
| 0x56 | `ior` | §7.5.58 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x57 | `sxor` | §7.5.109 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x58 | `ixor` | §7.5.68 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x59 | `sinc` | §7.5.89 | [ber_tags_preserve_encoded_values_and_object_identity](../../crates/vesta-card/tests/extended_apdu.rs#L667) |
| 0x5A | `iinc` | §7.5.45 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x5B | `s2b` | §7.5.81 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x5C | `s2i` | §7.5.82 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x5D | `i2b` | §7.5.26 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x5E | `i2s` | §7.5.27 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x5F | `icmp` | §7.5.32 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |

## Branches and subroutines

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x60 | `ifeq` | §7.5.39 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x61 | `ifne` | §7.5.39 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x62 | `iflt` | §7.5.39 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x63 | `ifge` | §7.5.39 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x64 | `ifgt` | §7.5.39 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x65 | `ifle` | §7.5.39 | [extended_response_preserves_every_block_and_caps_ne_at_short_maximum](../../crates/vesta-card/tests/extended_apdu.rs#L106) |
| 0x66 | `ifnull` | §7.5.43 | [typed_reference_arrays_preserve_their_component_and_elements_on_reopen](../../crates/vesta-profile/tests/static_fields.rs#L495) |
| 0x67 | `ifnonnull` | §7.5.41 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x68 | `if_acmpeq` | §7.5.35 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x69 | `if_acmpne` | §7.5.35 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x6A | `if_scmpeq` | §7.5.37 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x6B | `if_scmpne` | §7.5.37 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x6C | `if_scmplt` | §7.5.37 | [bip_channels_route_to_their_applet_until_close_or_reset](../../crates/vesta-card/tests/extended_apdu.rs#L1168) |
| 0x6D | `if_scmpge` | §7.5.37 | [chained_t0_envelope_can_put_le_in_its_own_fragment](../../crates/vesta-card/tests/extended_apdu.rs#L275) |
| 0x6E | `if_scmpgt` | §7.5.37 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x6F | `if_scmple` | §7.5.37 | [converter_cap_install_and_process](../../crates/vesta-profile/tests/ts48.rs#L1047) |
| 0x70 | `goto` | §7.5.24 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x71 | `jsr` | §7.5.69 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x72 | `ret` | §7.5.79 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |

## Switch and return

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x73 | `stableswitch` | §7.5.106 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x74 | `itableswitch` | §7.5.66 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x75 | `slookupswitch` | §7.5.94 | [proactive_send_waits_before_triggering_the_next_subscriber](../../crates/vesta-card/tests/applet_lifecycle.rs#L1350) |
| 0x76 | `ilookupswitch` | §7.5.50 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x77 | `areturn` | §7.5.7 | [ordinary_library_interface_dispatches_to_a_local_object](../../crates/vesta-profile/tests/static_fields.rs#L634) |
| 0x78 | `sreturn` | §7.5.99 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x79 | `ireturn` | §7.5.60 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x7A | `return` | §7.5.80 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |

## Fields, calls and objects

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x7B | `getstatic_a` | §7.5.23 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x7C | `getstatic_b` | §7.5.23 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x7D | `getstatic_s` | §7.5.23 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x7E | `getstatic_i` | §7.5.23 | [imported_reference_arguments_preserve_owner_identity](../../crates/vesta-profile/tests/ts48.rs#L1838) |
| 0x7F | `putstatic_a` | §7.5.78 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x80 | `putstatic_b` | §7.5.78 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x81 | `putstatic_s` | §7.5.78 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x82 | `putstatic_i` | §7.5.78 | [imported_reference_arguments_preserve_owner_identity](../../crates/vesta-profile/tests/ts48.rs#L1838) |
| 0x83 | `getfield_a` | §7.5.20 | [converter_helper_instances_keep_separate_fields_across_abort_and_restart](../../crates/vesta-profile/tests/ts48.rs#L2917) |
| 0x84 | `getfield_b` | §7.5.20 | [instantiable_parent_and_child_share_statics_and_restore_inherited_fields](../../crates/vesta-profile/tests/static_fields.rs#L146) |
| 0x85 | `getfield_s` | §7.5.20 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x86 | `getfield_i` | §7.5.20 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x87 | `putfield_a` | §7.5.75 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0x88 | `putfield_b` | §7.5.75 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0x89 | `putfield_s` | §7.5.75 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0x8A | `putfield_i` | §7.5.75 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0x8B | `invokevirtual` | §7.5.57 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x8C | `invokespecial` | §7.5.55 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x8D | `invokestatic` | §7.5.56 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x8E | `invokeinterface` | §7.5.54 | [ordinary_library_interface_dispatches_to_a_local_object](../../crates/vesta-profile/tests/static_fields.rs#L634) |
| 0x8F | `new` | §7.5.70 | [applet_package_supports_256_public_static_fields_and_methods_per_class](../../crates/vesta-profile/tests/static_fields.rs#L1215) |
| 0x90 | `newarray` | §7.5.71 | [dynamically_allocated_primitive_arrays_share_identity_and_transactions](../../crates/vesta-profile/tests/static_fields.rs#L711) |
| 0x91 | `anewarray` | §7.5.6 | [maximum_array_lengths_and_last_elements_survive_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1230) |
| 0x92 | `arraylength` | §7.5.8 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x93 | `athrow` | §7.5.11 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0x94 | `checkcast` | §7.5.16 | [typed_arrays_keep_their_runtime_component_through_aliases_and_restart](../../crates/vesta-profile/tests/static_fields.rs#L442) |
| 0x95 | `instanceof` | §7.5.53 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |

## Wide increments and branches

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0x96 | `sinc_w` | §7.5.90 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
| 0x97 | `iinc_w` | §7.5.46 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0x98 | `ifeq_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x99 | `ifne_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9A | `iflt_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9B | `ifge_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9C | `ifgt_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9D | `ifle_w` | §7.5.40 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9E | `ifnull_w` | §7.5.44 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0x9F | `ifnonnull_w` | §7.5.42 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA0 | `if_acmpeq_w` | §7.5.36 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA1 | `if_acmpne_w` | §7.5.36 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA2 | `if_scmpeq_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA3 | `if_scmpne_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA4 | `if_scmplt_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA5 | `if_scmpge_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA6 | `if_scmpgt_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA7 | `if_scmple_w` | §7.5.38 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |
| 0xA8 | `goto_w` | §7.5.25 | [installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine](../../crates/vesta-profile/tests/opcode_branches.rs#L5) |

## Wide indexes and implicit receiver fields

| Encoding | Instruction | VM clause | Test |
| --- | --- | --- | --- |
| 0xA9 | `getfield_a_w` | §7.5.22 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xAA | `getfield_b_w` | §7.5.22 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xAB | `getfield_s_w` | §7.5.22 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xAC | `getfield_i_w` | §7.5.22 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xAD | `getfield_a_this` | §7.5.21 | [default_null_static_array_is_readable_and_survives_restore](../../crates/vesta-profile/tests/static_fields.rs#L326) |
| 0xAE | `getfield_b_this` | §7.5.21 | [full_snapshot_restores_all_instances_and_shared_statics](../../crates/vesta-profile/tests/static_fields.rs#L60) |
| 0xAF | `getfield_s_this` | §7.5.21 | [library_instance_fields_use_the_declaring_layout_after_reopen](../../crates/vesta-profile/tests/static_fields.rs#L1028) |
| 0xB0 | `getfield_i_this` | §7.5.21 | [numeric_opcodes_execute_full_width_through_apdu](../../crates/vesta-profile/tests/static_fields.rs#L1485) |
| 0xB1 | `putfield_a_w` | §7.5.77 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xB2 | `putfield_b_w` | §7.5.77 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xB3 | `putfield_s_w` | §7.5.77 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xB4 | `putfield_i_w` | §7.5.77 | [wide_field_instructions_resolve_both_bytes_of_pool_indices](../../crates/vesta-profile/tests/static_fields.rs#L1516) |
| 0xB5 | `putfield_a_this` | §7.5.76 | [java_lang_exception_objects_preserve_their_class_and_identity](../../crates/vesta-profile/tests/static_fields.rs#L559) |
| 0xB6 | `putfield_b_this` | §7.5.76 | [proactive_send_waits_before_triggering_the_next_subscriber](../../crates/vesta-card/tests/applet_lifecycle.rs#L1350) |
| 0xB7 | `putfield_s_this` | §7.5.76 | [library_constructors_initialize_direct_and_subclass_objects](../../crates/vesta-profile/tests/static_fields.rs#L879) |
| 0xB8 | `putfield_i_this` | §7.5.76 | [overlapping_int_locals_and_implicit_int_field_preserve_full_width](../../crates/vesta-profile/tests/static_fields.rs#L1530) |
