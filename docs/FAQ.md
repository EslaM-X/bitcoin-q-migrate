# FAQ

**Is Q-Migrate a new post-quantum signature algorithm?**
No. That is the January-2027 drafts' job (SHRINCS-family and others).
Inventing a competing signature here would be irresponsible duplication.

**Does it freeze, burn, or redistribute old coins?**
No — the opposite is a design invariant: `NoActivity ≠ LostOwnership`.
MSE-1 assumes voluntary migration and is compatible with any legacy policy
the community later chooses, including none.

**Does it need a soft fork / hard fork?**
No. MSE-1 is wallet/audit-layer (Applications). Future consensus PQ paths
plug into its registry; they are not prerequisites.

**Why not just publish the seed in OP_RETURN like the BitMEX diagram?**
That diagram is post-freeze *rescue* research. Publishing a seed: works once,
exposes the wallet's entire history, and opens a ~100-block race/censorship
window. For migration, sweeping with a normal spend is strictly better.
MSE-1 rejects secret-bearing evidence outright.

**What does the QMR hash prove?**
By itself, nothing about ownership — it binds public facts (source, destination
commitment, policy, chain) so an auditor can re-derive and compare them.
Ownership proof remains Bitcoin's spend authorization.

**Are the prototype signatures real?**
No. They are SHA-256 MAC stand-ins in a simulation harness, labelled as such
in code. Never use the prototype with real keys/funds.

**Why genesis-hash binding?**
Off-chain evidence has no txid-style chain binding. Without it, a valid
regtest/testnet migration receipt could be replayed as mainnet evidence.
Field 0x02 closes that.

**What if reviewers show this already exists?**
Then per §13 of the paper we merge into that work or withdraw the duplicate
component. A prior-art issue is the best contribution anyone can make here.

**How do I run it?**
`cd prototype && python3 -m unittest test_qmigrate -v` (Python 3, stdlib only).
