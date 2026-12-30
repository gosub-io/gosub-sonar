- A bypass entry with a port that is an address is compared as an address: `[0:0:0:0:0:0:0:1]:853`
  covers `[::1]:853`, which went through the proxy. One that is a name covers names only: `2.53:853`
  and `.192.0.2.53:853` no longer cover `192.0.2.53:853`, which went past it
