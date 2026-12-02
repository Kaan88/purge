//! The assistant (docs/M6_PLAN.md §2.5): provider adapters, the fixed instruction texts, the strict
//! check of an answer and the outbox. Linked by `purge-ui` only (`xtask check-deps` rule 7).
//!
//! Its public API takes a [`purge_model::agent::AgentView`] and nothing else from the machine. The
//! crate is empty until package M6-ASSIST; M6-CONTRACT only adds it to the workspace so that rule 7
//! holds from the start.
