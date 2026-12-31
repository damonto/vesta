/// Supply voltage applied to the card contacts, in CCID bPowerSelect encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Voltage {
    /// 5 V
    ClassA = 1,
    /// 3 V
    ClassB = 2,
    /// 1.8 V
    ClassC = 3,
}

impl Voltage {
    pub(super) const fn class_bit(self) -> u8 {
        1 << (self as u8 - 1)
    }
}

/// A nonempty set of supply voltages in CCID bVoltageSupport encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoltageSupport(u8);

impl VoltageSupport {
    pub const ALL: Self = Self(0b111);

    /// Bits 0, 1 and 2 represent 5 V, 3 V and 1.8 V respectively.
    /// An empty set or a reserved bit yields `None`.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            1..=0b111 => Some(Self(bits)),
            _ => None,
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub(super) fn select(self, power_select: u8, active: Option<Voltage>) -> Option<Self> {
        // A warm reset keeps the voltage of the active ICC (CCID §6.1.1).
        let available = active.map_or(self.0, Voltage::class_bit);
        let selected = match power_select {
            0 => available,
            1..=3 => available & (1 << (power_select - 1)),
            _ => return None,
        };
        Self::from_bits(selected)
    }
}
