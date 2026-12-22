"""Tests for Linux SSH running-process discovery."""

import inspect
import os
import re
import subprocess
from types import SimpleNamespace

import pytest

from app.connectors.base import DiscoveredSoftware
from app.connectors.linux_ssh import (
    LinuxSSHConnector,
    analyze_process_inventory,
    build_owner_lookup_command,
    discover_process_inventory,
    extract_process_candidate,
    infer_process_name_version,
    parse_owner_lookup_output,
    parse_proc_meta,
    parse_ps_processes,
)


def test_parse_ps_standard_and_ef_fallback_skip_noise():
    standard = """
      1 root     systemd          /sbin/init
     10 root     [kthreadd]       [kthreadd]
    101 nginx    nginx            nginx: master process /usr/sbin/nginx
    102 root     ps               ps -eo pid=,user=,comm=,args=
    103 root     head             head -n 500
    104 www-data python3          /usr/bin/python3 /opt/myapp-1.2.3/bin/myapp
"""
    rows = parse_ps_processes(standard)
    assert [row["pid"] for row in rows] == [1, 101, 104]
    assert rows[1]["user"] == "nginx"
    assert rows[1]["args"] == "nginx: master process /usr/sbin/nginx"

    fallback = """UID        PID  PPID  C STIME TTY          TIME CMD
root         1     0  0 10:00 ?        00:00:01 /sbin/init
root        55     1  0 10:00 ?        00:00:00 [kworker/0:1]
root        56     1  0 10:00 ?        00:00:00 ps -ef
app       1234  1233  0 10:00 ?        00:00:02 /opt/app-2.0/server.py
"""
    ef_rows = parse_ps_processes(fallback)
    assert [(row["pid"], row["user"]) for row in ef_rows] == [(1, "root"), (1234, "app")]
    assert ef_rows[1]["args"] == "/opt/app-2.0/server.py"

    numeric_uid = "1000       55     1  0 10:00 ?        00:00:01 /opt/app-2.0/server.py\n"
    numeric_rows = parse_ps_processes(numeric_uid)
    assert [(row["pid"], row["ppid"], row["user"]) for row in numeric_rows] == [(55, 1, "1000")]


def test_unmanaged_native_binary_groups_pids_users_and_commands():
    rows = parse_ps_processes(
        """100 alpha myapp /opt/myapp-1.2.3/bin/myapp --serve
101 beta myapp /opt/myapp-1.2.3/bin/myapp --serve
102 alpha myapp /opt/myapp-1.2.3/bin/myapp --worker
"""
    )
    ownership = {
        "/opt/myapp-1.2.3/bin/myapp": {
            "resolved": "/opt/myapp-1.2.3/bin/myapp",
            "owner": "",
        }
    }
    items, stats = analyze_process_inventory(rows, ownership, True, [])

    assert len(items) == 1
    item = items[0]
    assert item.source_type == "running_process"
    assert item.name == "myapp"
    assert item.version == "1.2.3"
    assert item.ecosystem == "Native"
    assert item.available_version is None
    assert item.metadata["artifact_path"] == "/opt/myapp-1.2.3/bin/myapp"
    assert item.metadata["executable"] == "/opt/myapp-1.2.3/bin/myapp"
    assert item.metadata["runtime"] == "Native"
    assert item.metadata["pids"] == [100, 101, 102]
    assert item.metadata["users"] == ["alpha", "beta"]
    assert item.metadata["commands"] == [
        "/opt/myapp-1.2.3/bin/myapp --serve",
        "/opt/myapp-1.2.3/bin/myapp --worker",
    ]
    assert item.metadata["managed_by_package_manager"] is False
    assert item.metadata["version_source"] == "path"
    assert stats["running_process_count"] == 3
    assert stats["unmanaged_process_count"] == 1
    assert stats["unmanaged_processes"] == ["myapp (/opt/myapp-1.2.3/bin/myapp)"]
    assert stats["running_package_count"] == 0


def test_unmanaged_interpreter_scripts_and_relative_module():
    rows = parse_ps_processes(
        """200 app python3 /usr/bin/python3 /opt/app-2.0/server.py --port 8080
201 app node node /srv/frontend-1.4.0/server.js
202 app node node server.js
203 app node node -e console.log('inline')
204 app python3 /usr/bin/python3 -m myproj.worker --once
205 root sh /bin/sh -c echo hi
"""
    )
    ownership = {
        "/opt/app-2.0/server.py": {"resolved": "/opt/app-2.0/server.py", "owner": ""},
        "/srv/frontend-1.4.0/server.js": {"resolved": "/srv/frontend-1.4.0/server.js", "owner": ""},
    }
    items, stats = analyze_process_inventory(rows, ownership, True, [])
    by_path = {item.metadata["artifact_path"]: item for item in items}

    assert by_path["/opt/app-2.0/server.py"].name == "app"
    assert by_path["/opt/app-2.0/server.py"].version == "2.0"
    assert by_path["/opt/app-2.0/server.py"].ecosystem == "Python"
    assert by_path["/opt/app-2.0/server.py"].metadata["executable"] == "/usr/bin/python3"

    assert by_path["/srv/frontend-1.4.0/server.js"].name == "frontend"
    assert by_path["/srv/frontend-1.4.0/server.js"].version == "1.4.0"
    assert by_path["/srv/frontend-1.4.0/server.js"].ecosystem == "Node.js"

    assert by_path["server.js"].name == "server"
    assert by_path["server.js"].ecosystem == "Node.js"
    assert by_path["server.js"].metadata["version_source"] == ""

    assert by_path["myproj.worker"].ecosystem == "Python"
    assert by_path["myproj.worker"].metadata["artifact_path"] == "myproj.worker"

    assert "inline" not in " ".join(by_path)
    assert stats["running_process_count"] == 6
    assert stats["unmanaged_process_count"] == 4


def test_managed_nginx_title_args_annotate_package_without_duplicate():
    existing = DiscoveredSoftware(
        name="nginx",
        version="1.24.0-1",
        ecosystem="Debian:12",
        source_type="os_package",
        metadata={"arch": "amd64"},
    )
    rows = parse_ps_processes(
        """300 root nginx nginx: master process /usr/sbin/nginx -g daemon off;
301 www-data nginx nginx: worker process
"""
    )
    ownership = {
        "/usr/sbin/nginx": {"resolved": "/usr/sbin/nginx", "owner": "nginx"},
        "nginx": {"resolved": "/usr/sbin/nginx", "owner": "nginx"},
    }
    items, stats = analyze_process_inventory(rows, ownership, True, [existing])

    assert items == []
    assert existing.metadata["running"] is True
    assert existing.metadata["running_pids"] == [300, 301]
    assert existing.metadata["running_users"] == ["root", "www-data"]
    assert stats["running_package_count"] == 1
    assert stats["unmanaged_process_count"] == 0


def test_unknown_pkg_manager_heuristic_filters_system_prefixes():
    rows = parse_ps_processes(
        """400 root sshd /usr/sbin/sshd -D
401 root tool /opt/custom/bin/tool
402 app node node /home/app/app.js
403 app node node ./local-server.js
"""
    )
    ownership = {
        "/usr/sbin/sshd": {"resolved": "/usr/sbin/sshd", "owner": ""},
        "/opt/custom/bin/tool": {"resolved": "/opt/custom/bin/tool", "owner": ""},
        "/home/app/app.js": {"resolved": "/home/app/app.js", "owner": ""},
        "./local-server.js": {"resolved": "./local-server.js", "owner": ""},
    }
    items, stats = analyze_process_inventory(rows, ownership, False, [])
    paths = {item.metadata["artifact_path"] for item in items}
    assert paths == {"/opt/custom/bin/tool", "/home/app/app.js", "./local-server.js"}
    assert stats["unmanaged_process_count"] == 3


def test_infer_name_and_version_from_path_segments():
    assert infer_process_name_version("/opt/myapp-1.2.3/bin/myapp") == ("myapp", "1.2.3")
    assert infer_process_name_version("/opt/app-2.0/server.py") == ("app", "2.0")
    assert infer_process_name_version("/opt/tools/myapp_v2.0/worker.js") == ("myapp", "2.0")
    assert infer_process_name_version("/opt/tools/myapp@1.2.3/main.py") == ("myapp", "1.2.3")
    assert infer_process_name_version("/opt/tools/v1.2.3/server.py") == ("tools", "1.2.3")
    assert infer_process_name_version("./server.js") == ("server", "")
    assert infer_process_name_version("../app.py") == ("app", "")


def test_owner_lookup_script_is_one_bounded_command_with_quoted_candidates():
    script = build_owner_lookup_command(
        ["/opt/my app/bin/tool", "server.js", "nginx"],
        "apt-get",
        {"/opt/my app/bin/tool": "path", "server.js": "relative", "nginx": "bare"},
    )
    assert "export LC_ALL=C" in script
    assert "dpkg-query -S" in script
    assert "emit_candidate '/opt/my app/bin/tool' '/opt/my app/bin/tool'" in script
    assert "printf '%s\\037%s\\037%s\\n' server.js '' ''" in script
    assert "command -v --" in script
    assert "readlink -f" in script


@pytest.mark.asyncio
async def test_discover_process_inventory_async_owner_lookup_with_fake_ssh():
    calls: list[str] = []

    class FakeSSH:
        async def run(self, command: str, timeout: int = 30):
            calls.append(command)
            return SimpleNamespace(
                ok=True,
                exit_code=0,
                stdout=(
                    "/opt/tool-1.0/bin/tool\x1f/opt/tool-1.0/bin/tool\x1f\n"
                    "/opt/app-2.0/server.py\x1f/opt/app-2.0/server.py\x1f\n"
                    "/usr/sbin/nginx\x1f/usr/sbin/nginx\x1fnginx\n"
                    "nginx\x1f/usr/sbin/nginx\x1fnginx\n"
                ),
            )

    existing = DiscoveredSoftware(
        name="nginx",
        version="1.24.0-1",
        ecosystem="Debian:12",
        source_type="os_package",
        metadata={},
    )
    procs = """500 root nginx nginx: master process /usr/sbin/nginx
501 app python3 /usr/bin/python3 /opt/app-2.0/server.py
502 app tool /opt/tool-1.0/bin/tool --serve
"""
    items, stats = await discover_process_inventory(FakeSSH(), "apt-get", [existing], procs)

    assert len(calls) == 1
    assert "dpkg-query -S" in calls[0]
    assert existing.metadata["running"] is True
    assert existing.metadata["running_pids"] == [500]
    assert existing.metadata["running_users"] == ["root"]
    assert {item.name for item in items} == {"app", "tool"}
    assert all(item.source_type == "running_process" for item in items)
    assert stats["running_process_count"] == 3
    assert stats["running_package_count"] == 1
    assert stats["unmanaged_process_count"] == 2


@pytest.mark.asyncio
async def test_discover_process_inventory_falls_back_when_lookup_empty():
    class EmptySSH:
        async def run(self, command: str, timeout: int = 30):
            return SimpleNamespace(ok=True, exit_code=0, stdout="")

    procs = """600 root sshd /usr/sbin/sshd -D
601 root tool /opt/tool-1.0/bin/tool
"""
    items, stats = await discover_process_inventory(EmptySSH(), "apt-get", [], procs)
    assert [item.metadata["artifact_path"] for item in items] == ["/opt/tool-1.0/bin/tool"]
    assert stats["unmanaged_process_count"] == 1


def test_parse_ps_skips_kernel_threads_by_ppid_and_transient_sshd_sessions():
    rows = parse_ps_processes(
        """1 0 root systemd /sbin/init
2 0 root kthreadd kthreadd
4 2 root kworker/R-rcu_gp kworker/R-rcu_gp
5 2 root ksoftirqd/0 ksoftirqd/0
10 1 root sshd sshd: /usr/bin/sshd -D [listener]
11 1 root sshd sshd: user@notty
12 1 root sshd sshd: user@pts/0
13 1 root sshd sshd: user [priv]
14 1 root sshd sshd: /usr/sbin/sshd -D
"""
    )
    assert [row["pid"] for row in rows] == [1, 10, 14]
    assert [row["ppid"] for row in rows] == [0, 1, 1]


def test_parse_ps_keeps_ppid_two_user_process_when_proc_meta_shows_it():
    rows = parse_ps_processes(
        """30 2 app worker /opt/app-1.0/worker
"""
        ,
        """30\t/opt/app-1.0/worker\t/opt/app-1.0/worker\x1f
""",
    )
    assert [row["pid"] for row in rows] == [30]
    assert rows[0]["exe"] == "/opt/app-1.0/worker"


def test_parse_ps_attaches_proc_meta_argv_exe_for_paths_with_spaces():
    rows = parse_ps_processes(
        """50 1 app tool /opt/my app/bin/tool --serve
===PROC_META===
50\t/opt/my app/bin/tool\t/opt/my app/bin/tool\x1f--serve\x1f
"""
    )
    assert rows[0]["argv"] == ["/opt/my app/bin/tool", "--serve"]
    assert rows[0]["exe"] == "/opt/my app/bin/tool"
    proc = extract_process_candidate(rows[0])
    assert proc is not None
    assert proc["artifact"] == "/opt/my app/bin/tool"
    assert proc["kind"] == "path"
    assert proc["executable"] == "/opt/my app/bin/tool"


def test_parse_proc_meta_reads_docker_flag_and_preserves_tabs():
    meta = parse_proc_meta(
        "1\t/bin/app\t1\t/bin/app\x1farg\twith-tab\x1f\n"
        "2\t/bin/x\t0\t/bin/x\x1f\n"
        "3\t/bin/old\t/bin/old\x1flegacy\x1f\n"
    )
    assert meta[1]["in_docker"] is True
    assert meta[1]["argv"] == ["/bin/app", "arg\twith-tab"]
    assert meta[2]["in_docker"] is False
    assert meta[3]["in_docker"] is False
    assert meta[3]["argv"] == ["/bin/old", "legacy"]


def test_parse_ps_skips_docker_container_processes_from_proc_meta():
    existing = DiscoveredSoftware(
        name="nginx",
        version="1.24.0-1",
        ecosystem="Debian:12",
        source_type="os_package",
        metadata={},
    )
    rows = parse_ps_processes(
        """60 1 root nginx nginx: master process /usr/sbin/nginx
61 1 app nginx nginx: master process /usr/sbin/nginx
62 1 app python3 /usr/bin/python3 /opt/container-1.0/server.py
===PROC_META===
60\t/usr/sbin/nginx\t0\tnginx: master process /usr/sbin/nginx\x1f
61\t/usr/sbin/nginx\t1\tnginx: master process /usr/sbin/nginx\x1f
62\t/usr/bin/python3\t1\t/usr/bin/python3\x1f/opt/container-1.0/server.py\x1f
"""
    )
    assert [row["pid"] for row in rows] == [60]
    items, stats = analyze_process_inventory(
        rows,
        {"/usr/sbin/nginx": {"resolved": "/usr/sbin/nginx", "owner": "nginx"}},
        True,
        [existing],
    )
    assert items == []
    assert existing.metadata["running_pids"] == [60]
    assert stats["unmanaged_process_count"] == 0


def test_native_bare_command_uses_proc_exe_when_available():
    rows = parse_ps_processes(
        """51 1 app tool tool --serve
===PROC_META===
51\t/usr/local/bin/tool\ttool\x1f--serve\x1f
"""
    )
    proc = extract_process_candidate(rows[0])
    assert proc is not None
    assert proc["artifact"] == "/usr/local/bin/tool"
    assert proc["kind"] == "path"
    assert proc["executable"] == "/usr/local/bin/tool"


def _candidate(args: str, **extra):
    row = {"pid": 900, "ppid": 1, "user": "app", "comm": "", "args": args, **extra}
    return extract_process_candidate(row)


@pytest.mark.parametrize(
    ("args", "expected_artifact", "expected_runtime"),
    [
        ("/usr/bin/python3 -I -E /opt/app-2.0/server.py", "/opt/app-2.0/server.py", "Python"),
        ("/usr/bin/python3 -W ignore -X dev /opt/app-2.0/server.py", "/opt/app-2.0/server.py", "Python"),
        ("/usr/bin/python3 -m pkg.worker", "pkg.worker", "Python"),
        ("/usr/bin/python3 -um pkg.worker", "pkg.worker", "Python"),
        ("/usr/bin/python3 -c 'print(1)'", None, "Python"),
        ("/usr/bin/python3 -uc 'print(1)'", None, "Python"),
        ("/bin/bash -e -x -r /opt/tool-1.0/run.sh", "/opt/tool-1.0/run.sh", "Shell"),
        ("/bin/bash -ec 'echo hi'", None, "Shell"),
        ("/usr/bin/perl -d -Mstrict /opt/app-1.0/app.pl", "/opt/app-1.0/app.pl", "Perl"),
        ("/usr/bin/perl -I lib -e 'print 1'", None, "Perl"),
        ("/usr/bin/ruby -x -I lib -r json /opt/app-1.0/app.rb", "/opt/app-1.0/app.rb", "Ruby"),
        ("/usr/bin/ruby -we 'puts 1'", None, "Ruby"),
        ("/usr/bin/node --conditions=foo --experimental-loader ./loader.mjs /srv/app-1.0/server.js", "/srv/app-1.0/server.js", "Node.js"),
        ("/usr/bin/node --eval 'console.log(1)'", None, "Node.js"),
        ("/usr/bin/node --print=1", None, "Node.js"),
        ("/usr/bin/node -pe '1'", None, "Node.js"),
        ("/usr/bin/php -c /etc/php.ini /var/www/app-1.0/index.php", "/var/www/app-1.0/index.php", "PHP"),
        ("/usr/bin/php -r 'echo 1;'", None, "PHP"),
        ("/usr/bin/lua -l math /opt/lua-1.0/main.lua", "/opt/lua-1.0/main.lua", "Lua"),
        ("/usr/bin/lua -lmath /opt/lua-1.0/main.lua", "/opt/lua-1.0/main.lua", "Lua"),
        ("/usr/bin/lua --eval 'print(1)'", None, "Lua"),
    ],
)
def test_runtime_specific_value_and_inline_flags(args, expected_artifact, expected_runtime):
    proc = _candidate(args)
    if expected_artifact is None:
        assert proc is None
    else:
        assert proc is not None
        assert proc["artifact"] == expected_artifact
        assert proc["runtime"] == expected_runtime


def test_java_classpath_wildcards_and_lists():
    assert _candidate("java -jar /opt/app-2.0/app.jar")["artifact"] == "/opt/app-2.0/app.jar"
    assert _candidate("java -cp /opt/app-2.0/lib/* com.example.Main")["artifact"] == "/opt/app-2.0"
    assert _candidate("java -cp /opt/app-2.0/lib/a.jar:/opt/app-2.0/lib/b.jar com.example.Main")["artifact"] == "/opt/app-2.0"
    assert _candidate("java -cp /opt/app-2.0/lib/dep.jar com.example.Main")["artifact"] == "/opt/app-2.0"
    assert _candidate("java -cp lib/* com.example.Main")["artifact"] == "com.example.Main"
    assert _candidate("java com.example.Main")["artifact"] == "com.example.Main"


def test_dotnet_exec_and_run_project_artifacts():
    assert _candidate("dotnet exec /opt/app-2.0/MyApp.dll --arg")["artifact"] == "/opt/app-2.0/MyApp.dll"
    assert _candidate("dotnet run --project /opt/app-2.0")["artifact"] == "/opt/app-2.0"
    assert _candidate("dotnet run --project=/opt/app-2.0")["artifact"] == "/opt/app-2.0"
    assert _candidate("dotnet run -p /opt/app-2.0")["artifact"] == "/opt/app-2.0"
    assert _candidate("dotnet /opt/app-2.0/MyApp.dll")["artifact"] == "/opt/app-2.0/MyApp.dll"
    assert _candidate("dotnet build") is None


def test_env_wrapper_unwraps_flags_assignments_and_split_string():
    proc = _candidate("env FOO=1 /usr/bin/python3 /opt/app-2.0/server.py")
    assert proc is not None
    assert proc["runtime"] == "Python"
    assert proc["artifact"] == "/opt/app-2.0/server.py"
    assert proc["executable"] == "/usr/bin/python3"

    proc = _candidate("/usr/bin/env -i -u BAR -C /tmp FOO=1 /usr/bin/node /srv/app-1.0/server.js")
    assert proc is not None
    assert proc["runtime"] == "Node.js"
    assert proc["artifact"] == "/srv/app-1.0/server.js"

    proc = _candidate("/usr/bin/env -S '/usr/bin/python3 /opt/app-2.0/server.py'")
    assert proc is not None
    assert proc["artifact"] == "/opt/app-2.0/server.py"

    assert _candidate("/usr/bin/env -i /bin/bash -ec 'echo hi'") is None


def test_parse_owner_lookup_output_preserves_tab_in_path():
    parsed = parse_owner_lookup_output(
        "/opt/my\tapp/bin/tool\x1f/opt/my\tapp/bin/tool\x1fmyowner\n"
        "server.js\x1f\x1f\n"
    )
    assert parsed["/opt/my\tapp/bin/tool"] == {"resolved": "/opt/my\tapp/bin/tool", "owner": "myowner"}
    assert parsed["server.js"] == {"resolved": "", "owner": ""}


def _write_exe(directory, name: str, body: str):
    path = directory / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def _run_lookup_script(script: str, tmp_path):
    env = os.environ.copy()
    env["PATH"] = f"{tmp_path}:{env.get('PATH', '/usr/bin:/bin')}"
    return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, env=env, timeout=10)


def test_owner_lookup_shell_filters_apt_diversions_and_matches_exact_literal_path(tmp_path):
    _write_exe(
        tmp_path,
        "dpkg-query",
        """if [ "$1" = "-W" ]; then echo pkg-a; exit 0; fi
if [ "$1" = "-S" ]; then
  target="$2"
  printf 'diversion by oldpkg from: %s\n' "$target"
  printf 'wrongpkg: /other/path\n'
  printf 'pkg-one, pkg-two: %s\n' "$target"
fi
""",
    )
    candidate = "/opt/app/lib[1]/tool"
    script = build_owner_lookup_command(
        [candidate], "apt-get", {candidate: "path"}
    )
    result = _run_lookup_script(script, tmp_path)
    assert result.returncode == 0
    parsed = parse_owner_lookup_output(result.stdout)
    assert parsed[candidate] == {"resolved": candidate, "owner": "pkg-one"}


def test_owner_lookup_shell_strips_apk_version_hash(tmp_path):
    _write_exe(
        tmp_path,
        "apk",
        """if [ "$1" = "info" ]; then
  if [ "$2" = "-W" ]; then
    echo "/opt/app/tool is owned by foo-1.2.3~deadbeef-r0"
  else
    echo "foo-1.2.3~deadbeef-r0"
  fi
fi
""",
    )
    candidate = "/opt/app/tool"
    script = build_owner_lookup_command([candidate], "apk", {candidate: "path"})
    result = _run_lookup_script(script, tmp_path)
    assert result.returncode == 0
    parsed = parse_owner_lookup_output(result.stdout)
    assert parsed[candidate]["owner"] == "foo"


def test_owner_lookup_shell_sanity_check_exits_empty_when_db_missing(tmp_path):
    _write_exe(
        tmp_path,
        "dpkg-query",
        """if [ "$1" = "-W" ]; then exit 0; fi
if [ "$1" = "-S" ]; then echo "pkg: $2"; fi
""",
    )
    script = build_owner_lookup_command(["/opt/app/tool"], "apt-get", {"/opt/app/tool": "path"})
    result = _run_lookup_script(script, tmp_path)
    assert result.returncode == 0
    assert result.stdout == ""
    assert "rpm -qa" in build_owner_lookup_command(["/opt/app/tool"], "rpmmgr", {})
    assert "pacman -Q" in build_owner_lookup_command(["/opt/app/tool"], "pacman", {})
    assert "apk info" in build_owner_lookup_command(["/opt/app/tool"], "apk", {})


def test_owner_lookup_shell_handles_leading_dash_and_non_absolute_command_v(tmp_path):
    _write_exe(
        tmp_path,
        "dpkg-query",
        """if [ "$1" = "-W" ]; then echo pkg-a; exit 0; fi
if [ "$1" = "-S" ]; then echo "pkg: $2"; fi
""",
    )
    dash_tool = _write_exe(tmp_path, "-tool", "exit 0\n")
    script = build_owner_lookup_command(
        ["-tool", "true"], "apt-get", {"-tool": "bare", "true": "bare"}
    )
    result = _run_lookup_script(script, tmp_path)
    assert result.returncode == 0
    parsed = parse_owner_lookup_output(result.stdout)
    assert parsed["-tool"]["resolved"] == str(dash_tool)
    assert parsed["true"]["resolved"] == "/usr/bin/true"


def test_unresolved_bare_native_candidate_included_only_when_lookup_succeeds():
    rows = parse_ps_processes("700 1 app mystery mystery --flag")
    items, stats = analyze_process_inventory(
        rows, {"mystery": {"resolved": "", "owner": ""}}, True, []
    )
    assert len(items) == 1
    assert items[0].metadata["artifact_path"] == "mystery"
    assert items[0].metadata["executable"] == ""
    assert items[0].metadata["runtime"] == "Native"
    assert stats["unmanaged_process_count"] == 1

    items, stats = analyze_process_inventory(rows, {}, False, [])
    assert items == []
    assert stats["unmanaged_process_count"] == 0


@pytest.mark.asyncio
async def test_discover_process_inventory_looks_up_more_than_120_candidates():
    paths = [f"/opt/app{i}-1.0/bin/tool{i}" for i in range(130)]
    existing = [
        DiscoveredSoftware(
            name=f"pkg{i}",
            version="1.0",
            ecosystem="Debian:12",
            source_type="os_package",
            metadata={},
        )
        for i in range(130)
    ]
    index_by_path = {path: i for i, path in enumerate(paths)}
    commands: list[str] = []

    class FakeSSH:
        async def run(self, command: str, timeout: int = 30):
            commands.append(command)
            found = re.findall(r"^emit_candidate (\S+)", command, flags=re.M)
            lines = [
                f"{candidate}\x1f{candidate}\x1fpkg{index_by_path[candidate]}"
                for candidate in found
                if candidate in index_by_path
            ]
            return SimpleNamespace(ok=True, exit_code=0, stdout="\n".join(lines))

    procs = "\n".join(
        f"{500 + i} 1 app tool {path}" for i, path in enumerate(paths)
    )
    items, stats = await discover_process_inventory(FakeSSH(), "apt-get", existing, procs)
    assert len(commands) == 1
    assert paths[-1] in commands[0]
    assert items == []
    assert stats["unmanaged_process_count"] == 0
    assert stats["running_package_count"] == 130
    assert all(item.metadata.get("running") is True for item in existing)


def test_process_probe_uses_grouped_ps_fallback_and_proc_meta_section():
    source = inspect.getsource(LinuxSSHConnector.collect_inventory)
    assert "(LC_ALL=C ps -eo pid=,ppid=,user=,comm=,args= 2>/dev/null || LC_ALL=C ps -ef 2>/dev/null) | head -n 500 || true" in source
    assert "===PROC_META===" in source
    assert "*/docker/*|*docker-*.scope*" in source
    assert "< \\\"$d/cgroup\\\"" in source
