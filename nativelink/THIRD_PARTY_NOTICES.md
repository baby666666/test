# Source and licensing

NativeLink is an independent customization. It is not an official SagerNet client
or an iKuai vendor release. Application display names and identifiers use a
separate NativeLink identity.

The mobile patches modify SagerNet's Android and Apple clients. The pinned core
and client revisions are listed in `upstream.lock.json`; `prepare_mobile.py`
retrieves those exact source revisions and applies the provided changes. Preserve
their original notices and licenses in builds and distributions. The upstream
licenses include GPL-3.0-or-later and additional naming/association requirements.

Router configuration generation follows the existing NativeRouting sing-box
exporter. The adapter calls NativeRouting's documented native action surface; it
does not redistribute the proprietary iKuai operating-system image.

The new NativeLink code and patches are provided under GPL-3.0-or-later. The full
GPL v3 text is included as `COPYING`. Third-party source retains its original
license. When distributing compiled clients, provide the corresponding pinned
source, NativeLink changes and build instructions along with the binaries.
