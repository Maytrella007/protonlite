# Review and reconcile Proton contact groups by email ID

Read `groups, email_index = client.contact_groups()`. The group dictionary
is keyed by label ID. Each entry includes its name, member email IDs and snapshot.
Use `client.save_contact_group(group_id, name, addresses, group["snapshot"])` to
replace membership, or empty strings for the ID and snapshot to create a group.

Each address must match exactly one indexed email. The write checks the previous
snapshot and reads back membership. A rename, additions and removals can succeed
independently. Refresh the group after a failure.
