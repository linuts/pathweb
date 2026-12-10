//! Non-Linux builds compile the dashboard and the mock prober, and refuse
//! live probes with a clear error. Path discovery uses Linux raw sockets.

use super::ProbeError;

pub struct RealProber;

pub struct ProberGuard {
    pub prober: RealProber,
}

pub fn spawn(
    _protocols: &[crate::model::Protocol],
    _versions: &[u8],
    _pps: u32,
) -> Result<ProberGuard, ProbeError> {
    Err(ProbeError::Msg(
        "live probes are implemented for Linux. Use `pathweb demo` on this OS.".into(),
    ))
}

impl RealProber {
    pub async fn trace(
        &self,
        _job: &super::TraceJob,
    ) -> Result<Vec<crate::model::RawTrace>, ProbeError> {
        Err(ProbeError::Msg("live probes are Linux-only".into()))
    }
}
