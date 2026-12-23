#!/bin/bash
# Regression tests for av.sh: exit codes, "not CLEAN" on an incomplete scan,
# damaged archives, quarantine / --restore, the -w watch, updates.
#   sudo tests/run.sh [path/to/av.sh]      (needs yara, zip; root)
# Works in a private temp dir, no network. EVERY scan call here must have its
# own -d inside that dir: without it av.sh scans its default (/mnt), and with
# -q that moves other people's files.
AV=$(readlink -f "${1:-$(dirname "$0")/../av.sh}")
[ "$(id -u)" = 0 ] || { echo "run as root (owner/quarantine tests)"; exit 2; }
pass=0; fail=0; only="${ONLY:-}"
ok(){ echo "PASS $1"; pass=$((pass+1)); }; bad(){ echo "FAIL $1 :: ${2:-}"; fail=$((fail+1)); }
chk(){ local n="$1" d="$2"; shift 2; if "$@"; then ok "$n"; else bad "$n" "$d"; fi; }   # name, detail, command
want(){ [ -z "$only" ] || [[ " $only " == *" $1 "* ]]; }
export ORPHUS_REPO_URL=none
B=$(mktemp -d /root/orphus_tests.XXXXXX) || exit 2
NY=""; trap 'rm -rf -- "${B:?}" ${NY:+"$NY"}' EXIT
mkdir -p $B/app $B/sig/yara/rules/webshells $B/sig/custom $B/clean $B/bad; cp "$AV" $B/app/av.sh; A=$B/app/av.sh; S=$B/sig
cd "$B" || exit 2
SH='<?php eval(base64_decode("eA==")); ?>'
echo 'rule php_eval_b64 { strings: $a = "eval(base64_decode(" condition: $a }' > $S/yara/rules/webshells/ws.yar
echo 'known bad file' > $B/known.bin
printf '%s\tTest.Known\n' "$(sha256sum $B/known.bin | cut -d' ' -f1)" > $S/custom/custom.sha256
echo hello > $B/clean/a.txt; printf '%s' "$SH" > $B/bad/s.php
run(){ out=$("$A" -s $S -j 1 -o $B/r.txt "$@" 2>&1); rc=$?; }
has(){ grep -qaE -- "$1" <<<"$out"; }; hasnt(){ ! has "$1"; }
tl(){ grep -aE 'FAIL|WARN|CLEAN|Threats|INCOMPL|\[!\]' <<<"$out" | tail -4 | tr '\n' '~'; }
run -d $B/clean   # builds the pack once

if want 1; then   # ---- exit codes
run -d $B/clean; [ $rc = 0 ] && has 'CLEAN' && ok "1 clean scan: 0 + CLEAN" || bad "1 clean" "rc=$rc"
run -d $B/bad;   chk "1 threat found: exit 1" "rc=$rc" [ $rc = 1 ]
run -d $B/clean -j abc; chk "1 bad option value: exit 2" "rc=$rc" [ $rc = 2 ]
run -d $B/clean --no-such-option; chk "1 unknown option: exit 2" "rc=$rc" [ $rc = 2 ]
fi

if want 2; then   # ---- incomplete scan is not CLEAN
run -d $B/nope; [ $rc = 2 ] && hasnt CLEAN && ok "2 missing -d: exit 2, no CLEAN" || bad "2 missing -d" "rc=$rc $(tl)"
mkdir -p $B/app/bin
cat > $B/app/bin/yara <<EOS
#!/bin/bash
# fails only on real scans (one-file self-test and --version still work)
case " \$* " in *" --scan-list "*) [ -f $B/fail_scan ] && { echo "internal error" >&2; exit 1; }
   [ -f $B/hang_scan ] && sleep 30 ;; esac
exec $(command -v yara) "\$@"
EOS
chmod +x $B/app/bin/yara; ln -sf "$(command -v yarac)" $B/app/bin/yarac
run -d $B/clean; chk "2 (wrapper yara itself is fine)" "rc=$rc $(tl)" [ $rc = 0 ]
: > $B/fail_scan
for m in threads workers; do
  run -d $B/clean --yara-mode $m; [ $rc = 2 ] && hasnt CLEAN && ok "2 yara fails ($m): exit 2, no CLEAN" || bad "2 yara fails $m" "rc=$rc $(tl)"
done
run -d $B/clean -I --incremental-cache $B/ic.tsv; ! grep -q 'a.txt' $B/ic.tsv && ok "2 yara fails: file not cached as clean by -I" || bad "2 -I caches unchecked file"
run -d $B/bad --yara-mode workers; rm -f $B/fail_scan
: > $B/hang_scan
( for i in $(seq 100); do p=$(pgrep -f 'worker.sh .*pool_yara' | head -1); [ -n "$p" ] && { sleep 1; pkill -9 -f 'worker.sh .*pool_(0|yara)'; break; }; sleep 0.2; done ) &
run -d $B/clean; wait; rm -f $B/hang_scan; pkill -f "$B/app/bin/yara" 2>/dev/null
[ $rc = 2 ] && hasnt CLEAN && ok "2 worker killed: exit 2, no CLEAN" || bad "2 worker killed" "rc=$rc $(tl)"
rm -rf $B/app/bin
fi

if want 3; then   # ---- archives that could not be opened
rm -rf $B/ar; mkdir -p $B/ar/in $B/ar/ok $B/ar/cut; printf '%s' "$SH" > $B/ar/in/x.php; head -c 300000 /dev/urandom > $B/ar/in/a.bin
(cd $B/ar/in && tar czf ../ok/f.tgz a.bin x.php && zip -q ../ok/f.zip a.bin x.php && tar cf ../ok/f.tar a.bin x.php)
run -d $B/ar/ok -A; has 'f.tgz.*x.php' && has 'f.zip.*x.php' && has 'f.tar.*x.php' && hasnt 'not \(fully\) checked' && ok "3 whole archives: found in all, none listed as unchecked" || bad "3 whole archives" "$(tl)"
for x in tgz zip tar; do head -c 200000 $B/ar/ok/f.$x > $B/ar/cut/c.$x; done
run -d $B/ar/cut -A; hasnt CLEAN && [ "$(grep -cE 'c\.(tgz|zip|tar)' $B/r.txt.unchecked 2>/dev/null)" = 3 ] && ok "3 truncated tgz/zip/tar: not CLEAN, listed" || bad "3 truncated" "rc=$rc $(tl) $(cat $B/r.txt.unchecked 2>/dev/null)"
run -d $B/ar/cut -A -I --incremental-cache $B/ic2.tsv; ! grep -q 'c.tgz' $B/ic2.tsv && ok "3 unopened archive is not cached as clean" || bad "3 -I archive"
mkdir -p $B/ar/own; mkdir -m 555 $B/ar/in/ro; echo 1 > $B/ar/in/ro/f; ln -s /etc/passwd $B/ar/in/lnk; ln $B/ar/in/a.bin $B/ar/in/hard; mkfifo $B/ar/in/ff; chown -R 1234:1234 $B/ar/in; tar czf $B/ar/own/b.tgz -C $B/ar/in .
for sb in auto simple none; do run -d $B/ar/own -A --sandbox-mode $sb; hasnt 'not \(fully\) checked' && has 'archive_member=.*x.php' && ok "3 normal backup (owners, links, fifo, 0555 dir), sandbox $sb: no false 'unchecked'" || bad "3 backup $sb" "$(tl) $(cat $B/r.txt.unchecked)"; done
BB=$(command -v busybox); if [ -n "$BB" ] && ! ldd "$BB" >/dev/null 2>&1; then   # B is under /root (0700)
mkdir -p $B/app/bin; cp "$BB" $B/app/bin/busybox
for sb in auto simple; do run -d $B/ar/ok -A --sandbox-mode $sb; hasnt 'not \(fully\) checked' && has 'f.tgz.*x.php' && has 'f.zip archive_member=x.php' && has 'f.tar archive_member=x.php' && ok "3 scanner in /root with its own busybox, sandbox $sb: archives are really opened" || bad "3 bundled busybox $sb" "$(tl) $(cat $B/r.txt.unchecked)"; done
ls -d /tmp/av_arch_*_bb.* >/dev/null 2>&1 && bad "3 busybox copy left behind" || ok "3 busybox copy removed after the scan"
run -d $B/ar/cut -A; [ "$(wc -l < $B/r.txt.unchecked)" = 3 ] && ok "3 truncated archives listed with busybox tools too" || bad "3 cut busybox" "$(cat $B/r.txt.unchecked)"
rm -rf $B/app/bin; fi
fi

if want 4; then   # ---- quarantine: what is moved, what is only reported
rm -rf $B/q $B/site; mkdir -p $B/site; cp $B/known.bin $B/site/k.bin; cp $B/bad/s.php $B/site/s.php
printf '\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\2\0\76\0' > $B/site/pic.jpg; head -c 200 /dev/zero >> $B/site/pic.jpg
(cd $B/bad && zip -q $B/site/backup.zip s.php)
run -d $B/site -A -q --quarantine-dir $B/q
[ ! -e $B/site/k.bin ] && [ ! -e $B/site/s.php ] && ok "4 signature hits are moved" || bad "4 moved" "$(ls $B/site)"
[ -e $B/site/backup.zip ] && has 'backup.zip' && ok "4 archive with a hit inside: reported, not moved" || bad "4 archive"
[ -e $B/site/pic.jpg ] && has 'DISGUISED_FILE.*pic.jpg' && ok "4 heuristic finding: reported, not moved" || bad "4 heuristic" "$(tl)"
D=/usr/share/orphus_test_$$; mkdir -p $D; cp $B/known.bin $D/k.bin
run -d $D -q --quarantine-dir $B/q; [ -e $D/k.bin ] && has 'k.bin' && ok "4 system path (/usr): reported, not moved" || bad "4 system path"; rm -rf $D
rm -rf $B/many; mkdir $B/many; for i in $(seq 12); do echo "$SH $i" > $B/many/$i.php; done
run -d $B/many -j 2 -q --quarantine-dir $B/q --quarantine-max 5; n=$(ls $B/many | wc -l); [ "$n" = 7 ] && has 'limit' && ok "4 --quarantine-max 5: 5 moved, 7 left and said so" || bad "4 limit" "left=$n $(tl)"
fi

if want 5; then   # ---- restore
rm -rf $B/q $B/site; mkdir -p $B/site; useradd -M orphtest 2>/dev/null
put(){ printf '%s %s' "$SH" "$1" > $B/site/s.php; chown orphtest:orphtest $B/site/s.php; chmod 640 $B/site/s.php; }
put one; run -d $B/site -q --quarantine-dir $B/q; put two; run -d $B/site -q --quarantine-dir $B/q
[ "$(ls $B/q | grep -c 's.php')" = 2 ] && ok "5 second file from the same path keeps the first copy" || bad "5 same path" "$(ls $B/q)"
out=$("$A" -d $B/none --quarantine-dir $B/q --restore list 2>&1); has 's.php' && ok "5 --restore list" || bad "5 list" "$out"
out=$("$A" -d $B/none --quarantine-dir $B/q --restore $B/site/s.php 2>&1); rc=$?
[ $rc = 0 ] && [ "$(cat $B/site/s.php 2>/dev/null)" = "$SH two" ] && [ "$(stat -c '%U %a' $B/site/s.php)" = "orphtest 640" ] && ok "5 restore: newest copy, owner and mode back" || bad "5 restore" "rc=$rc $out $(ls -l $B/site)"
out=$("$A" -d $B/none --quarantine-dir $B/q --restore $B/site/s.php 2>&1); rc=$?; [ $rc != 0 ] && [ "$(cat $B/site/s.php)" = "$SH two" ] && ok "5 restore never overwrites" || bad "5 overwrite" "rc=$rc $out"
rm -rf $B/site; mkdir $B/victim; ln -s $B/victim $B/site
out=$("$A" -d $B/none --quarantine-dir $B/q --restore $B/site/s.php 2>&1); rc=$?; [ $rc != 0 ] && [ -z "$(ls $B/victim)" ] && ok "5 restore through a symlinked dir refused" || bad "5 symlink" "rc=$rc $out"
rm -f $B/site; mkdir $B/site; f=$(ls $B/q/*s.php | head -1); chmod 600 "$f"; echo x >> "$f"
out=$("$A" -d $B/none --quarantine-dir $B/q --restore $B/site/s.php 2>&1); rc=$?; [ $rc != 0 ] && [ ! -e $B/site/s.php ] && ok "5 changed quarantined copy refused" || bad "5 hash" "rc=$rc $out"
long=$(printf 'a%.0s' $(seq 230)).php; printf '%s' "$SH" > $B/site/$long; run -d $B/site -q --quarantine-dir $B/q; [ ! -e $B/site/$long ] && ok "5 very long file name is quarantined too" || bad "5 long name"
userdel orphtest 2>/dev/null
fi

if want 6; then   # ---- watch: dead worker is noticed
for mode in inotify poll; do
[ $mode = inotify ] && ! command -v inotifywait >/dev/null && continue
rm -rf $B/w; mkdir -p $B/w $B/nobin; echo 1 > $B/w/a.txt
P=$PATH; if [ $mode = poll ]; then P=$B/nobin; for d in /usr/local/bin /usr/bin /bin /usr/sbin /sbin; do for x in $d/*; do n=${x##*/}; [ "$n" = inotifywait ] || [ -e "$B/nobin/$n" ] || ln -s "$x" "$B/nobin/$n"; done; done 2>/dev/null; fi
PATH=$P setsid "$A" -s $S -j 1 -d $B/w -w --watch-interval 1 -o $B/w.txt > $B/w.out 2>&1 & mp=$!
for i in $(seq 60); do grep -q 'Real-time:' $B/w.out && pgrep -f 'worker.sh .* rt ' >/dev/null && break; sleep 0.5; done; sleep 2
printf '%s' "$SH" > $B/w/n1.php; for i in $(seq 20); do grep -q 'n1.php' $B/w.txt && break; sleep 0.5; done
grep -q n1.php $B/w.txt && ok "6 watch ($mode): new shell reported" || bad "6 watch $mode" "$(tail -3 $B/w.out)"
pkill -9 -f 'worker.sh .* rt '; for i in $(seq 30); do kill -0 $mp 2>/dev/null || break; sleep 0.5; done
if kill -0 $mp 2>/dev/null; then bad "6 watch ($mode): worker killed, main process keeps running blind"; kill -TERM -$mp; wait $mp 2>/dev/null
else wait $mp; r=$?; [ $r = 2 ] && grep -qi 'real-time.*worker' $B/w.txt && ok "6 watch ($mode): worker killed -> exit 2, noted in the report" || bad "6 watch exit $mode" "rc=$r $(tail -2 $B/w.out)"; fi
pkill -f "inotifywait.*$B/w" 2>/dev/null
done
fi

if want 7; then   # ---- a site owner cannot fake a system path
rm -rf $B/pub; mkdir -p $B/pub/usr/share/nmap/scripts $B/pub/etc $B/pub/var; printf '%s' "$SH" > $B/pub/usr/share/nmap/scripts/x.php; echo 'x:x' > $B/pub/etc/passwd
echo '[|]/usr/share/nmap/' > $B/ign
chown -R 1234:1234 $B/pub; run -d $B/pub --ignore-sigs $B/ign; has 'x.php' && ok "7 public_html/usr/share/nmap/x.php is reported with -d public_html" || bad "7 hidden" "$(tl)"
chown -R 0:0 $B/pub; run -d $B/pub --ignore-sigs $B/ign; hasnt '\[!\].*x.php' && ok "7 root-owned copy of a system (mounted disk): system ignore lines still work" || bad "7 mounted copy" "$(tl)"
chown 1234 $B/pub/etc; run -d $B/pub --ignore-sigs $B/ign; has 'x.php' && ok "7 partly user-owned tree is not taken for a system root" || bad "7 mixed"
fi

if want 8 || want 10 || want 11; then   # ---- updates with a broken network
N=$B/net; mkdir -p $N; U=$B/usig; rm -rf $U; mkdir -p $U/clamav $U/hashes $U/maldet/sigs
mk(){ rm -rf $N/c; mkdir $N/c; for i in $(seq ${3:-3000}); do printf '%s:%d:%s-%d\n' "$(printf '%032x' $((i*7919)))" $i "$2" $i; done > $N/c/$1.hdb; tar czf $N/$1.tgz -C $N/c .; m=$(md5sum < $N/$1.tgz | cut -d' ' -f1); { printf '%-512s' "ClamAV-VDB:01 Jan 2026:1:3000:90:$m:sig:b:1"; cat $N/$1.tgz; } > $N/$1.cvd; }
mk main new; mk daily new; mkdir -p $N/m/x/sigs; echo 'aaaa:1:mal' > $N/m/x/sigs/md5v2.dat; tar czf $N/maldet.tgz -C $N/m x
for t in wget curl; do cat > $N/$t <<EOS
#!/bin/bash
# fake downloader: serves $N files; CUT=name -> first half and an error code
o=; u=; while [ \$# -gt 0 ]; do case "\$1" in -O|-o) o="\$2"; shift ;; http*) u="\$1" ;; esac; shift; done
case "\$u" in *main.cvd) f=main.cvd ;; *daily.cvd) f=daily.cvd ;; *maldet*) f=maldet.tgz ;; *mb-api*) [ -n "\$MBFAIL" ] && { echo '{"query_status":"unknown_auth_key"}'; exit 0; }; h=\$(printf '%064d' 7); echo "{\"data\":[{\"sha256_hash\":\"\$h\"}]}"; exit 0 ;; *) exit 8 ;; esac
[ "\$CUT" = all ] && { : > "\$o"; exit 4; }
if [ "\$CUT" = "\$f" ]; then head -c \$(( \$(stat -c %s $N/\$f) / 2 )) $N/\$f > "\$o"; exit \${CUTRC:-4}; fi
cat $N/\$f > "\$o"
EOS
chmod +x $N/$t; done
printf 'ref: refs/heads/x\n' > /dev/null; printf '#!/bin/sh\nexit 1\n' > $N/git; chmod +x $N/git
up(){ out=$(PATH=$N:$PATH "$A" -s $U -u "$@" 2>&1); rc=$?; }
for i in $(seq 4000); do echo "$(printf '%032x' $i):1:old-$i"; done | tee $U/clamav/main.hdb > $U/clamav/daily.hdb
CUT=main.cvd up; [ "$(grep -c old- $U/clamav/main.hdb)" = 4000 ] && ok "8 download cut in half: old main.hdb kept" || bad "8 cut" "$(wc -l < $U/clamav/main.hdb) lines"
[ $rc != 0 ] && ok "11 -u with a failed download: non-zero exit" || bad "11 -u rc" "rc=$rc"
CUT=main.cvd CUTRC=0 up; [ "$(grep -c old- $U/clamav/main.hdb)" = 4000 ] && ok "8 cut file with a success code: caught by the CVD md5" || bad "8 md5" "$(wc -l < $U/clamav/main.hdb) lines"
mkdir $B/mold; mv $U/maldet/* $B/mold/; CUT=maldet.tgz up; [ -z "$(ls $U/maldet/md5v2.dat $U/maldet/sigs/md5v2.dat 2>/dev/null)" ] && ok "8 cut maldet pack not installed" || bad "8 maldet cut"
up; [ "$(grep -c new- $U/clamav/main.hdb)" = 3000 ] && [ "$(grep -c new- $U/clamav/daily.hdb)" = 3000 ] && [ -n "$(find $U/maldet -name md5v2.dat)" ] && ok "8 good downloads are installed" || bad "8 good" "$(tl)"
[ -z "$(find $U -name '.new*' -o -name '*.tmp*' | head -1)" ] && ok "8 no staging leftovers" || bad "8 leftovers" "$(find $U -name '.new*')"
echo "$(printf '%064d' 1)	Old" > $U/hashes/malwarebazaar.sha256
MBFAIL=1 up --mb-key k; grep -q Old $U/hashes/malwarebazaar.sha256 && ok "10 failed MalwareBazaar query keeps the old hashes" || bad "10 mb wiped"
up --mb-key k; grep -q '0007	MalwareBazaar' $U/hashes/malwarebazaar.sha256 && ok "10 good MalwareBazaar reply installed" || bad "10 mb good" "$(cat $U/hashes/malwarebazaar.sha256)"
mkdir -p $B/su; cp "$AV" $B/su/av.sh; printf '#!/bin/sh\nexit 1\n' > $N/apt-get; chmod +x $N/apt-get
out=$(CUT=all PATH=$N:$PATH timeout 300 $B/su/av.sh --setup 2>&1); rc=$?; [ $rc != 0 ] && hasnt 'Setup complete' && ok "11 --setup without yara: non-zero, no 'complete'" || bad "11 setup" "rc=$rc $(tail -2 <<<"$out")"
fi

if want 12; then  # ---- --yara-url needs a checksum
mkdir -p $B/y12 $B/n12 $B/pk; cp "$AV" $B/y12/av.sh; cp -L "$(command -v yara)" "$(command -v yarac)" $B/pk/; tar czf $B/y.tgz -C $B/pk yara yarac; h=$(sha256sum $B/y.tgz | cut -d' ' -f1)
printf '#!/bin/bash\nwhile [ $# -gt 0 ]; do case "$1" in -O|-o) o="$2"; shift ;; http*) u="$1" ;; esac; shift; done; case "$u" in *y.tgz) cat %s > "$o" ;; *) exit 8 ;; esac\n' $B/y.tgz > $B/n12/wget; cp $B/n12/wget $B/n12/curl; printf '#!/bin/sh\nexit 1\n' > $B/n12/apt-get; chmod +x $B/n12/*
s(){ out=$(PATH=$B/n12:$PATH timeout 300 $B/y12/av.sh --setup --yara-url https://x/y.tgz "$@" 2>&1); }
s; [ ! -e $B/y12/bin/yara ] && has "$h" && ok "12 --yara-url without a checksum: refused, hash printed" || bad "12 nosum" "$(tl)"
s --yara-sha256 "$(printf '%064d' 1)"; [ ! -e $B/y12/bin/yara ] && ok "12 wrong checksum: refused" || bad "12 wrong"
s --yara-sha256 "$h"; [ -x $B/y12/bin/yara ] && ok "12 right checksum: installed" || bad "12 right" "$(tail -5 <<<"$out")"
fi

if want 14; then  # ---- strings in archives without YARA
rm -rf $B/s14; mkdir -p $B/s14/in; { head -c 700000 /dev/zero | tr '\0' 'x'; echo; printf '%s' "$SH"; } > $B/s14/in/big.txt; for i in 1 2 3; do echo "ok $i" > $B/s14/in/$i.txt; done; (cd $B/s14/in && zip -q ../a.zip *); rm -rf $B/s14/in
NY=$(mktemp -d /var/tmp/orphus_tests_bin.XXXXXX); chmod 755 $NY; for d in /usr/local/bin /usr/bin /bin /usr/sbin /sbin; do for x in $d/*; do n=${x##*/}; case "$n" in yara|yarac) ;; *) [ -e "$NY/$n" ] || ln -s "$x" "$NY/$n" ;; esac; done; done 2>/dev/null
mkdir -p $B/sig2/custom; cp $S/custom/custom.sha256 $B/sig2/custom/
out=$(PATH=$NY "$A" -s $B/sig2 -d $B/s14 -j 1 -A -o $B/r14.txt 2>&1); rc=$?; has 'archive_member=big.txt.pattern' && ok "14 no YARA: string after 512 KB in an archive member is found" || bad "14 deep string" "rc=$rc $(tl)"
fi

if want 18; then  # ---- no progress panel in a log
run -d $B/clean; ! grep -q $'\033\[5A' <<<"$out" && hasnt 'Avg Speed:' && ok "18 no progress panel when output is not a terminal" || bad "18 panel in log"
command -v script >/dev/null && { script -qec "$A -s $S -j 1 -d $B/clean -o $B/r.txt" /dev/null > $B/tty.out 2>&1; grep -q $'\033\[5A\|Workers :' $B/tty.out && ok "18 panel still drawn on a terminal" || bad "18 tty panel"; }
fi
if want 20; then  # ---- the archive sandbox never silently becomes "no sandbox"
rm -rf $B/sb; mkdir -p $B/sb $B/sbin; (cd $B/bad && zip -q $B/sb/a.zip s.php && tar czf $B/sb/a.tgz s.php)
# unzip/tar that record who ran them; "mount" that cannot make read-only binds
SB=$(mktemp -d /var/tmp/orphus_tests_sb.XXXXXX); chmod 755 $SB; mkdir -m 777 $SB/log
for t in unzip tar; do printf '#!/bin/bash\n[ "$(id -u)" = 0 ] && [ "$(readlink /proc/self/ns/user)" = "%s" ] && echo "%s as real root" >> %s/log/root\nexec %s "$@"\n' "$(readlink /proc/self/ns/user)" $t $SB "$(command -v $t)" > $SB/$t; chmod 755 $SB/$t; done
sbrun(){ out=$(PATH=$1:$PATH "$A" -s $S -j 1 -o $B/r.txt -d $B/sb -A --sandbox-mode $2 2>&1); rc=$?; }
mkdir -p $SB/nomount; printf '#!/bin/sh\ncase "$*" in *remount,ro*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v mount)" > $SB/nomount/mount; chmod 755 $SB/nomount $SB/nomount/mount
sbrun $SB/nomount:$SB chroot; [ ! -e $SB/log/root ] && ok "20 chroot binds not read-only: archive tool is not run as root outside the jail" || bad "20 chroot fallback" "$(sort $SB/log/root | uniq -c)"
[ $rc = 2 ] || [ $rc = 1 ] && has 'INCOMPLETE' && grep -q SANDBOX_FAILED $B/r.txt.unchecked && ok "20 chroot failed: SANDBOX_FAILED, incomplete" || bad "20 chroot report" "rc=$rc $(tl)"
rm -f $SB/log/root; mkdir -p $SB/nobw; printf '#!/bin/sh\nexit 1\n' > $SB/nobw/bwrap; chmod 755 $SB/nobw $SB/nobw/bwrap
sbrun $SB/nobw:$SB bwrap; hasnt 'archive_member' && has INCOMPLETE && grep -q SANDBOX_FAILED $B/r.txt.unchecked && ok "20 --sandbox-mode bwrap that cannot start: not unpacked, incomplete" || bad "20 bwrap" "rc=$rc $(tl)"
printf '#!/bin/sh\nexit 1\n' > $SB/nobw/unshare; chmod 755 $SB/nobw/unshare
sbrun $SB/nobw:$SB auto; has 'archive_member=s.php' && has 'sandbox.*simple' && hasnt INCOMPLETE && [ ! -e $SB/log/root ] && ok "20 auto without bwrap/unshare: 'simple', and the report says so" || bad "20 auto" "rc=$rc $(tl) $(cat $SB/log/root 2>/dev/null)"
printf '#!/bin/sh\nexit 1\n' | tee $SB/nobw/setpriv > $SB/nobw/runuser; chmod 755 $SB/nobw/*
sbrun $SB/nobw:$SB auto; [ ! -e $SB/log/root ] && ok "20 no way to drop root: never unpacked as root" || bad "20 root parser" "$(sort $SB/log/root | uniq -c)"
sbrun $SB none; has 'archive_member=s.php' && ok "20 --sandbox-mode none still works when asked for" || bad "20 none"
rm -rf -- "${SB:?}"
fi

if want 21; then  # ---- no unverified https
mkdir -p $B/n21 $B/a21/bin; cp "$AV" $B/a21/av.sh; for t in wget curl; do printf '#!/bin/sh\nexit 5\n' > $B/n21/$t; done    # "certificate not valid"
cat > $B/a21/bin/busybox <<EOS
#!/bin/bash
[ "\$1" = wget ] && { echo "\$*" >> $B/bbwget.log; [ "\$2" = --help ] && exit 0; exit 1; }
[ "\$1" = --list ] && { echo wget; exit 0; }
[ "\$1" = --help ] && { echo BusyBox; exit 0; }
exec busybox "\$@"
EOS
{ sed -n "/^net_fetch() {/,/^}/p" "$AV"; echo "OS=linux; BUSYBOX_BIN=$B/a21/bin/busybox; net_fetch https://example.org/x $B/dl21 5"; } > $B/f21.sh
chmod +x $B/n21/* $B/a21/bin/busybox; PATH=$B/n21:$PATH bash $B/f21.sh >/dev/null 2>&1; ! grep -q 'https://' $B/bbwget.log 2>/dev/null && ok "21 wget and curl refuse the certificate: busybox wget is not used for https" || bad "21 insecure fallback" "$(cat $B/bbwget.log)"
mkdir -p $B/s21; cp "$AV" $B/s21/av.sh; bbx=$(command -v busybox); for t in wget curl; do printf '#!/bin/bash\nwhile [ $# -gt 0 ]; do case "$1" in -O|-o) o="$2"; shift ;; http*) u="$1" ;; esac; shift; done; case "$u" in *mybb) cat %s > "$o" ;; *) exit 8 ;; esac\n' $bbx > $B/n21/$t; done; printf '#!/bin/sh\nexit 1\n' > $B/n21/apt-get; chmod +x $B/n21/*
s(){ out=$(PATH=$B/n21:$PATH timeout 300 $B/s21/av.sh --setup --busybox-url https://x/mybb "$@" 2>&1); }
h=$(sha256sum $bbx | cut -d' ' -f1); s; [ ! -e $B/s21/bin/busybox ] && has "$h" && ok "21 --busybox-url without a checksum: refused, hash printed" || bad "21 bb nosum"
s --busybox-sha256 "$h"; [ -x $B/s21/bin/busybox ] && ok "21 --busybox-url with the right checksum: installed" || bad "21 bb sum" "$(tl)"
fi

if want 22; then  # ---- ClamAV signature check with sigtool, if there is one
rm -rf $B/st; mkdir -p $B/st/net $B/st/sig/clamav; echo old > $B/st/sig/clamav/main.hdb; mkdir $B/st/c; echo "$(printf '%032x' 9):1:new" > $B/st/c/main.hdb; tar czf $B/st/m.tgz -C $B/st/c .; m=$(md5sum < $B/st/m.tgz | cut -d' ' -f1); { printf '%-512s' "ClamAV-VDB:x:1:1:90:$m:sig:b:1"; cat $B/st/m.tgz; } > $B/st/main.cvd
for t in wget curl; do printf '#!/bin/bash\nwhile [ $# -gt 0 ]; do case "$1" in -O|-o) o="$2"; shift ;; http*) u="$1" ;; esac; shift; done; case "$u" in *main.cvd|*daily.cvd) cat %s > "$o" ;; *) exit 8 ;; esac\n' $B/st/main.cvd > $B/st/net/$t; done; printf '#!/bin/sh\nexit 1\n' > $B/st/net/git
st(){ printf '#!/bin/sh\n%s\n' "$1" > $B/st/net/sigtool; chmod +x $B/st/net/*; out=$(PATH=$B/st/net:$PATH "$A" -s $B/st/sig -u 2>&1); }
st 'echo "ERROR: cvdinfo: Verification: Cant verify database integrity"; exit 1'; grep -q old $B/st/sig/clamav/main.hdb && ok "22 forged CVD (right md5, bad signature): sigtool rejects it, old base kept" || bad "22 forged"
st 'echo "Verification OK."'; grep -q new $B/st/sig/clamav/main.hdb && has 'signature' && ok "22 valid CVD signature: installed" || bad "22 valid" "$(tl)"
fi

if want 23; then  # ---- newline / TAB in names: the content is checked too
rm -rf $B/od; mkdir -p $B/od $'/tmp/orphus_t23\nd'; d2=$'/tmp/orphus_t23\nd'
printf '%s' "$SH" > $B/od/$'nl\nx.php'; printf '%s' "$SH" > $B/od/$'tab\tx.php'; printf '%s' "$SH" > $B/od/$'mix\001a\nb.php'; echo fine > $B/od/$'good\nname.txt'
mkdir $B/od/$'dir\nq'; printf '%s' "$SH" > $B/od/$'dir\nq'/in.php; cp $B/known.bin $B/od/$'k\n.bin'; (cd $B/bad && zip -q $B/od/z.zip s.php); mv $B/od/z.zip $B/od/$'z\n.zip'; printf 'ok' > $B/od/plain.txt
if command -v busybox >/dev/null; then F=$B/bbfind; mkdir -p $F; printf '#!/bin/sh\nexec busybox find "$@"\n' > $F/find; chmod +x $F/find; fi
for v in gnu busybox; do P=$PATH; [ $v = busybox ] && { [ -n "${F:-}" ] || continue; P=$F:$PATH; }
out=$(PATH=$P "$A" -s $S -j 2 -A -q --quarantine-dir $B/q23 -d $B/od -o $B/r23.txt -I --incremental-cache $B/ic23 2>&1); rc=$?
miss=; for x in 'YARA_MATCH.*od/nl.x.php' 'YARA_MATCH.*od/tab.x.php' 'YARA_MATCH.*od/mix.a.b.php' 'YARA_MATCH.*od/dir.q/in.php' 'KNOWN_MALWARE.*od/k..bin' 'z..zip archive_member=s.php'; do has "$x" || miss+=" [$x]"; done
[ -z "$miss" ] && ok "23 $v find: malware in files with newline/TAB names is found" || bad "23 $v content" "$miss"
[ "$(grep -c 'SUSPICIOUS_FILENAME' <<<"$out")" -ge 7 ] && has 'SUSPICIOUS_FILENAME.*good.name.txt.*content was checked' && ok "23 $v find: odd names reported, and whether the content was checked" || bad "23 $v names" "$(grep -c SUSPICIOUS_FILENAME <<<"$out")"
hasnt '\.odd|SUSPICIOUS_TMP_EXEC' && [ -e $B/od/$'nl\nx.php' ] && ! grep -aq 'od/nl\|od/tab\|od/good' $B/ic23 && ok "23 $v find: no internal paths shown, nothing moved, not cached" || bad "23 $v side effects" "$(grep -aE '\.odd|TMP_EXEC' <<<"$out" | head -2)"
done
rm -rf -- "$d2"
P=$PATH; PATH=$P setsid "$A" -s $S -j 1 -d $B/od -w --watch-interval 1 -o $B/w23.txt > $B/w23.out 2>&1 & mp=$!
for i in $(seq 60); do grep -q 'Real-time:' $B/w23.out && pgrep -f 'worker.sh .* rt ' >/dev/null && break; sleep 0.5; done; sleep 3
printf '%s' "$SH" > $B/od/$'live\nx.php'; for i in $(seq 20); do grep -q 'YARA_MATCH.*live.x.php' $B/w23.txt && break; sleep 0.5; done
grep -q 'YARA_MATCH.*live.x.php' $B/w23.txt && ok "23 watch: content of a newline-named file is checked" || bad "23 watch" "$(tail -3 $B/w23.txt)"; kill -TERM -$mp 2>/dev/null; wait $mp 2>/dev/null
fi
if want 24 && command -v gpg >/dev/null; then  # ---- signed bundles
export GNUPGHOME=$B/gh; mkdir -m 700 $B/gh $B/out; k(){ gpg --batch --quiet --passphrase '' --pinentry-mode loopback --quick-generate-key "$1" 2>/dev/null; }; k 'Rel <rel@t>'; k 'Two <two@t>'; k 'Two again <two2@t>'
b(){ out=$("$A" -s $S -d $B/clean --bundle "$@" 2>&1); rc=$?; }; vf(){ gpg --batch --verify "$1.asc" "$1" >/dev/null 2>&1; }
b $B/out/a.run --bundle-sign rel@t; [ $rc = 0 ] && vf $B/out/a.run && ok "24 .run signed, gpg --verify is happy" || bad "24 run" "rc=$rc $(tl)"
b $B/out/a --bundle-sign rel@t; [ $rc = 0 ] && vf $B/out/a.tar.gz && ok "24 .tar.gz signed (suffix added)" || bad "24 tgz" "rc=$rc $(tl)"
cp $B/out/a.run $B/out/x.run; cp $B/out/a.run.asc $B/out/x.run.asc; printf x >> $B/out/x.run; ! vf $B/out/x.run && ok "24 changed .run does not verify" || bad "24 tamper"
b $B/out/n.run --bundle-sign nobody@t; [ $rc = 2 ] && [ ! -e $B/out/n.run ] && has 'no secret key' && ok "24 unknown key: stops before building" || bad "24 nokey" "rc=$rc"
b $B/out/n.run --bundle-sign Two; [ $rc = 2 ] && has 'several' && ok "24 ambiguous key refused" || bad "24 ambiguous" "rc=$rc"
out=$("$A" -s $S -d $B/clean --bundle-sign rel@t 2>&1); rc=$?; [ $rc = 2 ] && has 'together with --bundle' && ok "24 --bundle-sign without --bundle: clear message" || bad "24 alone" "rc=$rc"
b $B/out/a.run; [ $rc = 0 ] && has 'older build' && ok "24 rebuilt without signing: old .asc is pointed out" || bad "24 stale"
[ -z "$(ls $B/out | grep -E 'asc\.|tmp')" ] && ok "24 no temp files left" || bad "24 leftovers" "$(ls $B/out)"
o=$($B/out/a.run -d $B/clean -j 1 2>&1); grep -q CLEAN <<<"$o" && ok "24 the .run still runs" || bad "24 run works"
gpgconf --kill all 2>/dev/null; unset GNUPGHOME
fi
echo "passed=$pass failed=$fail"; [ $fail = 0 ]
