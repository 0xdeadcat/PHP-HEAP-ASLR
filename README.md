# php-cgi still has the bug php-fpm fixed in 2019

out-of-bounds read in the CGI SAPI path-info backtracking.
heap aslr defeated with one request to a stock binary.
present in 8.5.12 - the release that shipped 2026-10-21 with today's critical RCE fixes.

```
sapi/cgi/cgi_main.c:1286        no guard
sapi/fpm/fpm/fpm_main.c:1159    (env_path_info && pilen > slen) ? ... : NULL
```

same function, same variable names, near-copy files. fpm got the guard in
october 2019, the CVE-2019-11043 underflow fix. cgi never did. the one-line
fix has been sitting upstream for 60 days, zero comments, unmerged:

https://github.com/php/php-src/pull/23411

opened 2026-08-22. it still didn't make today's emergency release.

## how it works

cgi.fix_pathinfo=1 (default). the SAPI walks SCRIPT_FILENAME backwards until it
finds a real file. the leftover fake suffix is `slen` bytes. PATH_INFO is
`pilen` bytes. the code does:

```c
path_info = env_path_info + pilen - slen;
```

no check that slen <= pilen. send SCRIPT_FILENAME=/docroot/app.php + 47 bytes
of filler and PATH_INFO=/x - the pointer lands 45 bytes below the buffer.

that pointer gets strlen'd for a putenv call. strlen reads forward until the
first NUL. everything between the bad pointer and the NUL lands in
`$_SERVER['PATH_INFO']`. the offset is yours - 1 to 65530, byte granular.

## what you read

the fastcgi env arena allocates param names and values in wire order. send
PATH_INFO as the first param and it sits low. read backwards from there:

```
-4    b'FO'           tail of the PATH_INFO key itself
-10   b'ATH_INFO'     the rest of the key
-20   b'ESPONDER'     FCGI_ROLE value from BEGIN_REQUEST
-28   b'I_ROLE'       FCGI_ROLE key
-47   6 raw bytes     malloc metadata. heap pointer.
```

at offset 47 the read lands on a truncated heap pointer. strlen stops at the
two zero high bytes, six come back.

## proof

leaked value and the worker's actual heap mapping, same process, same run:

```
leaked ptr    0x6483c43acc28
heap base     0x6483c419a000
delta         +0x212c28
```

the delta is the same on every boot. `heap_base = leaked - 0x212c28`. one
request, deterministic, stock ./configure --enable-cgi build.

root-level process_vm_readv on the same process confirmed the pointer lands
in the fcgi_hash_bucket array tail, and the heap base starts with the
fcgi_data_seg header followed by `application/x-www-form-urlencoded` - the
first env string the SAPI plants. the whole heap layout is the arena.

## why not a shell

the write side is a 1-byte NUL stomped and restored within the same block.
nothing between the stomp and the restore reads the stomped region. real OOB
write by classification, no-op in practice.

the shell is a chain: this leak gives you the heap base. the phar and soap
parse loops that missed the OOM rework give you the corruption. standard
leak-then-corrupt, both halves proven on 8.5.12 today.

## not the CVEs from this release

php2shell (CVE-2026-109618, CVE-2026-109619) is the hot pair fixed today.
LCFR found it: OOM leaves request memory half-initialized, stale global state
gets reused - session handling, fatal backtraces, opcache class caching.
every SAPI, php 5.4 through 8.5. fixed by reworking the allocator in a
423-file commit.

this bug is not in that commit. different code, different trigger, different
primitive. the release that closed php2shell shipped with this still in it.

also not wp2shell (CVE-2026-63030/60137). that's a wordpress core chain,
needs a vulnerable wordpress in front of any PHP. this one's in PHP itself
and fires before any application code runs.

## run it

```
python3 exploit.py
```

spawns php-cgi on localhost, does the walk, grabs the pointer, reads
/proc/pid/maps, prints the delta.

--
```
 _._     _,-'""`-._
(,-.`._,'(       |\`-/|
    `-.-' \ )-`( , o o)
          `-    \`_`"'-
      _SiCk // afficted.sh
```
