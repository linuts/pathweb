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
        job: &super::TraceJob,
    ) -> Result<Vec<crate::model::RawTrace>, ProbeError> {
        self.trace_with(job, |_trace: &crate::model::RawTrace| {})
            .await
    }

    pub async fn trace_with<F>(
        &self,
        _job: &super::TraceJob,
        _on_hop: F,
    ) -> Result<Vec<crate::model::RawTrace>, ProbeError>
    where
        F: Fn(&crate::model::RawTrace) + Send + Sync + 'static,
    {
        Err(ProbeError::Msg("live probes are Linux-only".into()))
    }
}
