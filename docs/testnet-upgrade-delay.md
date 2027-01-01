# TESTNET upgrade voting window

The factory uses a 60-second voting window on the actual Stellar TESTNET network
identity. PUBLIC and all other network identities retain seven days. The network
ID supplied by the Soroban host selects the duration; constructor labels, API
parameters and project settings cannot select the short window on PUBLIC.

`get_upgrade_voting_duration()` exposes the duration without authentication.
Proposal creation snapshots its deadline. Applying an upgrade remains impossible
before that deadline and still requires the existing voter quorum. Voting closes
at the deadline. Admin authentication, role grants and account authorization are
unchanged. The short window is intended for development and requires prompt voting.

Deployment uses a new TESTNET factory address. Existing factory proposals,
tenants and accounts remain unchanged, including their original deadlines.
Retain historical factory/code/BLS mappings when selecting a new current deployment
in the API; do not silently remap existing tenant records to the new factory.

Validation covers the 59/60-second boundary, PUBLIC seven-day behavior, unknown
network fallback, insufficient votes and the real factory WASM on both networks.
