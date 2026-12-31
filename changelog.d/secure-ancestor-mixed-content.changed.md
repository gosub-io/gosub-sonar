- **Breaking:** `RequestInit` has a new public field, `secure_ancestor`. A struct literal that lists
  every field needs it; `RequestInit::new` and `..RequestInit::default()` do not
