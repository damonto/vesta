//! C.S0016-D §3.5.7.1.6. REC_LENGTH bounds all nested system, RF and geo fields.
use super::{coordinates, geo, height, Decode, Fields};

fn optional(f: &mut Fields, width: usize) -> Decode<()> {
    if f.read(1)? != 0 {
        f.skip(width)?;
    }
    Ok(())
}

fn counted(f: &mut Fields, count_bits: usize, width: usize) -> Decode<()> {
    let count = usize::from(f.read(count_bits)?);
    f.skip(count * width)
}

fn optional_counted(f: &mut Fields, count_bits: usize, width: usize) -> Decode<()> {
    if f.read(1)? != 0 {
        counted(f, count_bits, width)?;
    }
    Ok(())
}

fn subnets(f: &mut Fields, pad_each: bool) -> Decode<()> {
    let count = f.read(8)?;
    for _ in 0..count {
        let start = f.position();
        let length = f.read(8)?;
        if length > 128 {
            return Err(4);
        }
        f.skip(usize::from(length))?;
        if pad_each {
            f.padding_from(start)?;
        }
    }
    Ok(())
}

fn system_info(f: &mut Fields, system: u8) -> Decode<()> {
    let start = f.position();
    match system {
        0 => {
            optional(f, 12)?; // MCC
            optional(f, 12)?; // MNC
            optional(f, 15)?; // SID
            optional_counted(f, 6, 16)?; // NIDs
            optional(f, 24 + 16)?; // MSC and cell
            optional_counted(f, 8, 16)?; // Base stations
            optional(f, 8)?; // Registration zone
        }
        1 => subnets(f, true)?,
        _ => return Err(4),
    }
    f.padding_from(start)
}

fn access_point_text(f: &mut Fields) -> Decode<()> {
    let length = usize::from(f.read(8)?);
    let mut text = f.take(8 * length)?;
    let encoding = text.read(5)?;
    let count = usize::from(text.read(8)?);
    // These encodings have fixed-width fields, or count Shift-JIS/Korean octets.
    let width = match encoding {
        0 | 5..=8 => 8,
        2 | 3 | 9 => 7,
        4 => 16,
        // The display encoding is a terminal capability. Preserve other
        // encodings within the declared text field.
        _ => return Ok(()),
    };
    text.skip(count * width)?;
    text.finish()
}

fn acquisition(f: &mut Fields) -> Decode<()> {
    if f.read(8)? != 0 {
        return Err(4);
    }
    let start = f.position();
    optional_counted(f, 8, 9)?;
    optional_counted(f, 8, 5 + 11)?;
    f.padding_from(start)
}

fn rf_info(f: &mut Fields) -> Decode<()> {
    let kind = f.read(8)?;
    if kind > 1 {
        return Err(4);
    }
    let start = f.position();
    let count = f.read(4)?;
    for _ in 0..count {
        let entry = f.position();
        optional_counted(f, 3, 9)?;
        if kind == 0 {
            counted(f, 2, 8)?; // Registration zones
        }
        for _ in 0..f.read(3)? {
            counted(f, 8, 1)?; // AP_ID_MSB
        }
        if kind == 0 {
            optional_counted(f, 6, 16)?;
            optional_counted(f, 8, 16)?;
        } else if f.read(1)? != 0 {
            subnets(f, false)?;
        }
        f.padding_from(entry)?;
    }
    f.padding_from(start)
}

fn coverage(mut f: Fields, has_info: bool, associated: bool) -> Decode<()> {
    let rf_count = f.read(4)?;
    if rf_count > 0 && (!has_info || associated) {
        return Err(4);
    }
    for _ in 0..rf_count {
        rf_info(&mut f)?;
    }
    let geo_count = f.read(4)?;
    if associated && geo_count > 0 {
        return Err(4);
    }
    for _ in 0..geo_count {
        geo(&mut f)?;
    }
    f.finish()
}

pub(super) fn read(input: &mut Fields, has_info: bool) -> Decode<()> {
    let length = input.read_word(16)? as usize;
    let mut f = input.take(length.checked_sub(2).ok_or(2)? * 8)?;
    f.skip(1)?; // PREF_NEG
    let start = f.position();
    let system_length = usize::from(f.read(8)?);
    let system = f.read(8)?;
    system_info(&mut f, system)?;
    optional_counted(&mut f, 8, 1)?; // Access point identifier prefix
    if f.read(1)? != 0 {
        access_point_text(&mut f)?;
    }
    optional(&mut f, 32)?;
    if f.read(1)? != 0 {
        coordinates(&mut f, 24)?;
    }
    if f.read(1)? != 0 {
        height(&mut f)?;
    }
    acquisition(&mut f)?;

    // The table has no ASSOCIATED_HRPD_PRESENT bit. SYSTEM_INFO_LENGTH
    // counts through the optional association fields in octets. For HRPD,
    // a one-bit flag can share the final octet with the preceding fields.
    // The outer REC_LENGTH also has to match the resulting coverage fields.
    if (f.position() - start).div_ceil(8) == system_length
        && coverage(f.clone(), has_info, false).is_ok()
    {
        return Ok(());
    }
    if system == 0 {
        f.skip(31)?; // Associated HRPD UZ_ID and UZ_SID
    }
    let associated = f.read(1)? != 0;
    if (system == 0 && associated) || (f.position() - start).div_ceil(8) != system_length {
        return Err(4);
    }
    coverage(f, has_info, associated)
}
