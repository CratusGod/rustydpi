# AUR package: rustydpi-bin

Packages the release build. `package()` runs `rustydpi --stage "$pkgdir"`, so the files and paths
always match what `rustydpi --install` lays out (except the unit, in `/usr/lib/systemd/system`, and
the command, in `/usr/bin`).

For each release:

1. Set `pkgver`, then `updpkgsums` (fills `sha256sums`; check it matches the release's `SHA256SUMS.txt`).
2. `makepkg -f && namcap rustydpi-bin-*.pkg.tar.zst`
3. `makepkg --printsrcinfo > .SRCINFO`
4. Copy `PKGBUILD`, `.SRCINFO` and `rustydpi.install` into your clone of
   `ssh://aur@aur.archlinux.org/rustydpi-bin.git`, commit and push.
