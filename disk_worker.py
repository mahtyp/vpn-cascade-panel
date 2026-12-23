"""Проверка диска на VPS через python3 - . Удаление только по явному вызову панели."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path


APT = ["apt-get", "-o", "Dpkg::Use-Pty=0", "-o", "Dir::Cache::pkgcache=",
       "-o", "Dir::Cache::srcpkgcache="]
VERSION = r"(\d+\.\d+\.\d+-\d+)"
IMAGE = re.compile(r"linux-image-" + VERSION + "-generic")
PACKAGE = re.compile(r"linux-(?:image|modules|modules-extra|tools|headers)-" + VERSION + r"(?:-generic)?")
ARCHIVES = Path("/var/cache/apt/archives")


def read(*cmd):
    return subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=90, text=True,
                                   env=dict(os.environ, LC_ALL="C")).rstrip("\n")


def kernel_candidates(versions, sizes, removable):
    # Для удаления заголовков и модулей APT должен предложить и сам образ той же версии.
    old = set(versions[2:])
    selected = []
    for name in removable:
        match = PACKAGE.fullmatch(name)
        if match and match[1] in old and name in sizes and "linux-image-" + match[1] + "-generic" in removable:
            selected.append(name)
    return sorted(selected)


def simulate(args):
    output = read(*APT, "-s", *args)
    if re.search(r"^(Inst|Conf) ", output, re.M):
        raise ValueError("APT предлагает также установить или настроить пакеты.")
    names = re.findall(r"^(?:Remv|Purg) (\S+)", output, re.M)
    count = re.search(r"(\d+) to remove\b", output)
    if not count or len(names) != int(count[1]):
        raise ValueError("Не удалось проверить полный план APT.")
    return set(names)


def purge_args(names):
    return ["-o", "APT::Get::AutomaticRemove=false", "purge", *names]


def kernel_plan(info):
    if Path("/run/reboot-required").exists():
        raise ValueError("Сначала нужна перезагрузка. После неё повторите проверку.")
    if read("dpkg", "--audit"):
        raise ValueError("Есть незавершённые операции dpkg.")
    sizes, versions = {}, []
    rows = read("dpkg-query", "-W", "-f=" + r"${db:Status-Abbrev}\t${Package}\t${Installed-Size}\n", "linux-*")
    for row in rows.splitlines():
        status, name, size = row.split("\t")
        if status[1:] != "i ":
            continue
        if status == "ii ":
            sizes[name] = int(size) * 1024
        if re.match(r"linux-image-(?:unsigned-)?\d", name):
            image = IMAGE.fullmatch(name)
            if not image:
                raise ValueError("Установлены разные варианты ядер или ядро не generic.")
            versions.append(image[1])
    versions.sort(key=lambda v: tuple(map(int, re.split("[.-]", v))), reverse=True)
    if not versions or versions[0] + "-generic" != info["current"]:
        raise ValueError("Работающее ядро не совпадает с последним установленным.")
    if len(versions) < 2:
        return {}
    keep = [v + "-generic" for v in versions[:2]]
    for kernel in keep:
        if not (Path("/boot/vmlinuz-" + kernel).is_file() and Path("/boot/initrd.img-" + kernel).is_file()
                and Path("/lib/modules", kernel).is_dir()):
            raise ValueError("Не удалось проверить файлы ядра " + kernel + ".")
    if Path("/var/lib/dkms/amneziawg").exists() or Path("/sys/module/amneziawg").exists():
        status = read("dkms", "status", "-m", "amneziawg")
        for kernel in keep:
            if not re.search(r"^amneziawg/[^,]+,\s*" + re.escape(kernel) + r",[^:\n]+: installed\s*$", status, re.M):
                raise ValueError("Не подтверждён модуль AmneziaWG для " + kernel + ".")
        info["awg"] = True
    info["fallback"] = keep[1]
    if len(versions) == 2:
        return {}
    names = kernel_candidates(versions, sizes, simulate(["autoremove", "--purge"]))
    if names and simulate(purge_args(names)) != set(names):
        raise ValueError("Состав удаления изменился. APT может затронуть другие пакеты.")
    return {name: sizes[name] for name in names}


def inspect_disk(identity, details=True):
    usage = shutil.disk_usage("/")
    cache = {p.name: p.stat().st_size for p in ARCHIVES.glob("*.deb") if p.is_file() and not p.is_symlink()}
    machine = Path("/etc/machine-id").read_text().strip()
    if not re.fullmatch("[0-9a-f]{32}", machine) or os.geteuid():
        raise ValueError("Проверьте доступ root и идентификатор сервера.")
    host = hashlib.sha256((identity + machine).encode()).hexdigest()
    info = dict(host=host, current=os.uname().release, total=usage.total, free=usage.free,
                cache=sum(cache.values()), packages={})
    try:
        info["packages"] = kernel_plan(info)
    except ValueError as exc:
        info["reason"] = str(exc)
    except (OSError, subprocess.SubprocessError):
        info["reason"] = "Не удалось проверить ядра и план APT. Повторите после завершения обновлений."
    if details:
        info["sizes"] = {}
        for path in ("/boot", "/usr/src", "/var/log", "/var/lib/apt/lists"):
            try:
                info["sizes"][path] = int(read("du", "-sx", "-B1", path).split()[0])
            except (OSError, subprocess.SubprocessError, ValueError):
                pass
    plan = [host, info["current"], info.get("fallback"), info["packages"], cache]
    info["token"] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return info


def clean(identity, host, token):
    info = inspect_disk(identity, False)
    if info["host"] != host or (token is not None and info["token"] != token):
        raise ValueError("Сервер или состав очистки изменился. Заново откройте «Диск и очистка».")
    if info.get("reason"):
        print("Ядра пропущены. " + info["reason"], flush=True)
    env = dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive")
    if info["cache"]:
        print("Очищаем кэш пакетов APT", flush=True)
        subprocess.run([*APT, "clean"], env=env, check=True, stdin=subprocess.DEVNULL)
    if info["packages"]:
        print("Сохраняем ядра", info["current"], "и", info["fallback"], flush=True)
        subprocess.run([*APT, "-y", *purge_args(list(info["packages"]))], env=env, check=True,
                       stdin=subprocess.DEVNULL)
    after = shutil.disk_usage("/").free
    print("Свободно %d → %d МБ%s" % (info["free"] // 2**20, after // 2**20,
                                     ". Ядра пропущены" if info.get("reason") else ""))


def main(identity, host=None, token=None):
    try:
        if host is None:
            print(json.dumps(inspect_disk(identity)))
        else:
            clean(identity, host, token)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(str(exc))
        raise SystemExit(1)
