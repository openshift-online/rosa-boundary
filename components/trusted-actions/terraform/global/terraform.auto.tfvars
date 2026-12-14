# The SQLite/EC2 IAM path (instance role/profile + global task role) stays in
# this root because prod runs with enable_aurora = false. No IAM deletions are
# approved here; Aurora stage uses its regional task role instead.
_deletion_approvals = []
