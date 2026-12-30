- **Breaking:** `RequestInit` has a new public field, `inherited_upgrade_origins`. A struct literal
  that lists every field needs it; `RequestInit::new` and `..RequestInit::default()` do not
