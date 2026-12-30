// Permanent records share the original immutable publication and signatures.
// Position is Namespace-wide, including across recovery Epochs.
export const evidenceSchema = [
  "CREATE TABLE denials (ns TEXT NOT NULL, epoch TEXT NOT NULL, revision INTEGER NOT NULL, position INTEGER NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(ns,position), UNIQUE(ns,epoch,revision), FOREIGN KEY(ns,epoch,revision) REFERENCES publications(ns,epoch,revision))",
  "CREATE TABLE emergency (ns TEXT PRIMARY KEY, capacity INTEGER NOT NULL, used INTEGER NOT NULL CHECK(used>=0 AND used<=capacity), FOREIGN KEY(ns) REFERENCES namespaces(id))",
];
