- `FetchRequest::inherited_upgrade_origins` and `RequestInit::inherited_upgrade_origins` (default
  empty), set with `with_inherited_upgrade_origins`: for a nested document, the origins of the
  documents above it that sent `upgrade-insecure-requests`. Under `MixedContentPolicy::Upgrade`, a
  link in a frame that navigates the whole tab to `http` on one of their hosts and ports is
  upgraded, as `upgrade-insecure-requests` does. Without them it is still sent as it is
