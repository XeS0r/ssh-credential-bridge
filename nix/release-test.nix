# Uses a release package the way someone without Nix would: unpack, install.sh,
# run the programs with an empty environment, check the remote binaries, update,
# uninstall. Run with `nix build .#checks.<system>.release`.
{ pkgs, tarball }:
pkgs.runCommand "credential-bridge-release-test"
  {
    nativeBuildInputs = [
      pkgs.binutils
      pkgs.file
    ];
  }
  ''
    set -euo pipefail
    export HOME=$TMPDIR/home NO_COLOR=1
    mkdir -p $HOME
    expect() { case "$2" in *"$1"*) ;; *) echo "expected '$1' in: $2" >&2; exit 1 ;; esac; }

    tar xzf ${tarball}/*.tar.gz -C $TMPDIR
    pkg=$(echo $TMPDIR/credential-bridge-*/)
    for f in $pkg/install.sh $pkg/LICENSE $pkg/README.md; do test -f "$f"; done

    echo "== static local programs"
    for bin in $pkg/bin/*; do
      if readelf -l "$bin" | grep -q "program interpreter"; then echo "$bin is dynamic" >&2; exit 1; fi
      env -i "$bin" --version
    done
    test "$(ls $pkg/bin)" = "$(printf 'credential-bridge-ctl\ncredential-bridged')"

    echo "== remote binaries under the names credential-bridge-ctl server add looks for"
    helpers=$pkg/share/credential-bridge/helpers
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl s390x-unknown-linux-gnu; do
      bin=$helpers/credential-bridge-remote-$target
      info=$(file -b "$bin")
      echo "$target: $info"
      if readelf -l "$bin" | grep -q "program interpreter"; then echo "$bin is dynamic" >&2; exit 1; fi
      case $target in
        x86_64-*) expect "x86-64" "$info" ;;
        aarch64-*) expect "ARM aarch64" "$info" ;;
        s390x-*) expect "S/390" "$info" ;;
      esac
    done

    echo "== install.sh"
    res=$(PATH=/usr/bin:/bin:$PATH sh $pkg/install.sh --prefix $TMPDIR/p)
    echo "$res"
    expect "✓ installed credential-bridge" "$res"
    expect "Next (see README.md):" "$res"
    expect "credential-bridge-ctl init" "$res"
    test -x $TMPDIR/p/bin/credential-bridge-ctl
    test -x $TMPDIR/p/bin/credential-bridged
    test -x $TMPDIR/p/share/credential-bridge/helpers/credential-bridge-remote-x86_64-unknown-linux-musl
    test -f $TMPDIR/p/share/man/man1/credential-bridge-ctl.1.gz
    test -f $TMPDIR/p/share/man/man1/credential-bridged.1.gz
    env -i HOME=$HOME $TMPDIR/p/bin/credential-bridge-ctl server ssh-config > /dev/null

    echo "== update removes what the new version no longer ships"
    old=share/credential-bridge/helpers/credential-bridge-remote-retired
    touch $TMPDIR/p/$old
    echo $old >> $TMPDIR/p/share/credential-bridge/installed-files
    res=$(sh $pkg/install.sh --prefix $TMPDIR/p)
    expect "✓ updated credential-bridge" "$res"
    test ! -e $TMPDIR/p/$old
    if grep -q retired $TMPDIR/p/share/credential-bridge/installed-files; then echo "manifest still lists it" >&2; exit 1; fi

    echo "== update with a configuration this version does not read"
    mkdir -p $TMPDIR/home/.config/credential-bridge
    printf 'version = 2\n' > $TMPDIR/home/.config/credential-bridge/config.toml
    res=$(env -u XDG_CONFIG_HOME HOME=$TMPDIR/home sh $pkg/install.sh --prefix $TMPDIR/p)
    echo "$res"
    expect "⚠ the configuration does not load with this version" "$res"
    expect "unsupported configuration version 2" "$res"
    expect "init --force" "$res"

    echo "== uninstall"
    res=$(sh $pkg/install.sh --prefix $TMPDIR/p --uninstall)
    expect "✓ removed credential-bridge" "$res"
    test ! -e $TMPDIR/p/bin/credential-bridge-ctl
    test ! -e $TMPDIR/p/share/credential-bridge
    test -z "$(find $TMPDIR/p -type f)"

    touch $out
  ''
