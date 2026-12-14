"""Linux audit.log lines in the RAW format documented by the Linux Audit project and the RHEL Security Guide ("Understanding Audit Log
Files"): SYNTHETIC test data, not taken from a host and NOT cross-checked against ausearch."""


def hx(s: str) -> str:
    return s.encode().hex().upper()


def syscall_exec(ts, serial, exe, argv, auid="1000", uid="1000", syscall="59", key="exec", node=None):
    pre = f"node={node} " if node else ""
    a = [f'{pre}type=SYSCALL msg=audit({ts}:{serial}): arch=c000003e syscall={syscall} success=yes exit=0 a0=10 a1=7ffd a2=55d a3=0 items=2 ppid=900 '
         f'pid={serial} auid={auid} uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=pts0 ses=3 '
         f'comm="{exe.rsplit("/", 1)[-1]}" exe="{exe}" subj=unconfined key="{key}"',
         f"{pre}type=EXECVE msg=audit({ts}:{serial}): argc={len(argv)} " + " ".join(
             f'a{i}="{x}"' if x.isprintable() and " " not in x and '"' not in x else f"a{i}={hx(x)}" for i, x in enumerate(argv)),
         f'{pre}type=CWD msg=audit({ts}:{serial}): cwd="/home/u"',
         f'{pre}type=PATH msg=audit({ts}:{serial}): item=0 name="{exe}" inode=1 dev=fd:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL',
         f"{pre}type=PROCTITLE msg=audit({ts}:{serial}): proctitle=" + "00".join(hx(x) for x in argv)]
    return a


def user(ts, serial, typ, acct, addr, res, exe="/usr/sbin/sshd", op="PAM:authentication", terminal="ssh", extra=""):
    return [f"type={typ} msg=audit({ts}:{serial}): pid=700 uid=0 auid=4294967295 ses=4294967295 subj=unconfined "
            f"msg='op={op} {extra}acct=\"{acct}\" exe=\"{exe}\" hostname={addr} addr={addr} terminal={terminal} res={res}'"]


def user_cmd(ts, serial, cmd, auid="1000"):
    return [f"type=USER_CMD msg=audit({ts}:{serial}): pid=800 uid=1000 auid={auid} ses=3 subj=unconfined "
            f"msg='cwd=\"/home/u\" cmd={hx(cmd)} exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'"]


def config_change(ts, serial, body):
    return [f"type=CONFIG_CHANGE msg=audit({ts}:{serial}): auid=0 ses=3 subj=unconfined {body}"]


def log(*groups) -> bytes:
    return ("\n".join(line for g in groups for line in g) + "\n").encode()
