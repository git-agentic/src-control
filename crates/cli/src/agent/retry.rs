use super::{plans, Batch};
use anyhow::{ensure, Context, Result};
use std::path::Path;

impl Batch {
    /// Prepare a separate attempt only after authenticating the failed slot.
    pub(super) fn retry(self, agent: usize, out: &Path) -> Result<()> {
        ensure!(
            (1..=self.plan.agents.len()).contains(&agent),
            "unknown agent"
        );
        let bundle = self.bundle()?;
        let receipt = self
            .receipt(agent, bundle.as_deref())?
            .context("no completed receipt for this agent")?;
        ensure!(
            self.proposal(agent, &receipt).is_err(),
            "agent already produced a valid proposal"
        );

        let mut plan = self.plan;
        plan.agents = vec![plan.agents.swap_remove(agent - 1)];
        plan.run = scl_crypto::random_hex(16);
        if let Some(private) = &mut plan.private {
            private.proposal.clone_from(&plan.run);
            private.require_approval = true;
        } else {
            plan.require_approval = true;
        }
        plans::save(out, &serde_json::to_vec_pretty(&plan)?)
    }
}
