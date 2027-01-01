use crate::ReaderCard;

/// A completed card command whose response is awaiting transport confirmation.
/// A transport consumes it once, after its final write or acknowledgement.
#[must_use = "confirm delivery or abandon the response"]
pub struct PendingResponse(Vec<u8>);

impl PendingResponse {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Confirm delivery and return the bytes for the caller or a retransmission cache.
    pub fn deliver(self, card: &mut impl ReaderCard) -> Vec<u8> {
        card.response_delivered(&self.0);
        self.0
    }

    /// Retire delivery state after a transport error or reset.
    pub fn abandon(self, card: &mut impl ReaderCard) {
        card.response_abandoned();
    }
}
