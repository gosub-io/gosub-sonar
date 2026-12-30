- reqwest's `blocking` feature is no longer enabled. This crate never used it; a crate that uses
  `reqwest::blocking` and got it through this one has to enable it itself
