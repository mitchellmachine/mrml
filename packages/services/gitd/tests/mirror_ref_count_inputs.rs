//! Ref inventories from stock Git's two-commit SHA-1 and SHA-256 fixtures.

pub const PREVIOUS_HEAD: &str = "refs/heads/main\n";
pub const CANDIDATE_HEAD: &str = "refs/heads/early\n";

pub struct StockRefs {
    pub format: &'static str,
    pub previous: String,
    pub candidate: String,
}

pub fn inventories() -> [StockRefs; 2] {
    // Stock git commit-tree over the empty tree, then over its child.
    [
        (
            "sha1",
            "ff8b99d632588af74b7fbf1bf3146d4eb560ba5a",
            "3075116eac9afbbc193f163f212fcfa6948b1d5e",
        ),
        (
            "sha256",
            "3122cd827f2e96ad53b3bc38838020e187bb8d1e46691e1a02c370045cbe6f10",
            "01814510ab18a6b587061a4da751a5cc18ac4bb2d68919237c1ac5f95667f9ba",
        ),
    ]
    .map(|(format, first, second)| StockRefs {
        format,
        previous: format!(
            "refs/heads/main {first}\nrefs/heads/old {first}\nrefs/tags/release {first}\n",
        ),
        candidate: format!(
            "refs/heads/early {second}\nrefs/heads/main {first}\nrefs/tags/new {second}\nrefs/tags/release {second}\n",
        ),
    })
}
