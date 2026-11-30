import pytest

from agentharbor.persona import Persona
from agentharbor.shell import CommandResult, VirtualShell, VirtualTree


@pytest.fixture
def shell(settings):
    persona = Persona.from_settings(settings)

    async def fetch(args):
        return CommandResult(stderr="Network is unreachable\n", status=7)

    return VirtualShell(persona, VirtualTree(persona), "root", fetch)


@pytest.mark.parametrize(
    "command,stdout,status",
    [
        ("pwd", "/root\n", 0),
        ("id -u", "0\n", 0),
        ("whoami", "root\n", 0),
        ("uname -m", "x86_64\n", 0),
        ("echo 'a; b | c > d'", "a; b | c > d\n", 0),
        ("echo '$HOME'", "$HOME\n", 0),
        ('echo "$HOME"', "/root\n", 0),
        (r"echo \$HOME", "$HOME\n", 0),
        ("false && echo skipped || echo fallback", "fallback\n", 0),
        ("true || echo skipped && echo accepted", "accepted\n", 0),
        ("false; echo $?", "1\n", 0),
        ("export CHECK=ready; echo $CHECK", "ready\n", 0),
        ("printf 'one\\ntwo\\n' | grep two | wc -l", "1\n", 0),
        ("echo first\necho second", "first\nsecond\n", 0),
        ("cat /missing", "", 1),
        ("made_up_command", "", 127),
        ("echo $(id)", "", 2),
        ("echo 'unfinished", "", 2),
        ("echo safe |", "", 2),
    ],
)
async def test_shell_semantics_and_safe_failures(shell, command, stdout, status):
    result = await shell.execute(command)
    assert result.stdout == stdout and result.status == status


async def test_virtual_writes_persist_only_in_connection_and_protect_shared_persona(
    shell, tmp_path
):
    command = "mkdir -p /tmp/review/a; cd /tmp/review; echo recorded > a/note; cat a/note"
    result = await shell.execute(command)
    assert result.status == 0 and result.stdout == "recorded\n"
    assert (await shell.execute("pwd")).stdout == "/tmp/review\n"
    assert (await shell.execute("echo more >> a/note; cat < a/note")).stdout == "recorded\nmore\n"
    original = shell.tree.read("/srv/app/config.json")
    assert (await shell.execute("echo modified > /srv/app/config.json")).status == 1
    assert (await shell.execute("echo modified > /tmp/../srv/app/config.json")).status == 1
    assert shell.tree.read("/srv/app/config.json") == original
    assert (await shell.execute(f"echo modified > '{tmp_path.as_posix()}/host-marker'")).status != 0
    assert not (tmp_path / "host-marker").exists()
    other = VirtualShell(shell.persona, VirtualTree(shell.persona), "root", shell.fetch)
    assert (await other.execute("cat /tmp/review/a/note")).status == 1


async def test_input_output_and_storage_quotas(shell):
    assert (await shell.execute("echo " + "a" * 1024)).status == 2
    assert (await shell.execute("echo " + "中" * 400)).status == 2
    assert (await shell.execute("echo '\x1b[31m'")).status == 2
    for _ in range(9):
        result = await shell.execute("echo " + "a" * 950 + " >> /tmp/quota")
    assert result.status == 1 and "quota" in result.stderr
    assert len(shell.tree.read("/tmp/quota").encode()) <= 8192
    output = await shell.execute("cat /tmp/quota")
    assert output.truncated and len((output.stdout + output.stderr).encode()) <= 2048


async def test_deploy_identity_and_virtual_permissions(shell):
    deploy = VirtualShell(shell.persona, shell.tree, "deploy", shell.fetch)
    assert (await deploy.execute("id -u")).stdout == "1000\n"
    assert (await deploy.execute("pwd")).stdout == "/home/deploy\n"
    assert (await deploy.execute("touch /root/forbidden")).status == 1
    assert (await deploy.execute("touch /home/deploy/allowed")).status == 0


async def test_environment_expansion_cannot_amplify_retained_values(shell):
    assert (await shell.execute("export A=" + "x" * 700)).status == 0
    for _ in range(3):
        previous = shell.env["A"]
        result = await shell.execute('export A="$A$A"')
        if len(previous.encode()) * 2 > 4096:
            assert result.status == 1 and "environment byte limit" in result.stderr
            assert shell.env["A"] == previous
        else:
            assert result.status == 0 and shell.env["A"] == previous + previous
    assert (await shell.execute("echo ready")).stdout == "ready\n"


async def test_environment_aggregate_budget_counts_utf8_bytes(shell):
    for command in ["export A=" + "中" * 300, 'export A="$A$A"', 'export A="$A$A"']:
        assert (await shell.execute(command)).status == 0
    for key in ["B", "C", "D"]:
        assert (await shell.execute(f"export {key}=$A")).status == 0
    before = shell.env.copy()
    result = await shell.execute("export E=$A")
    assert result.status == 1 and "environment byte limit" in result.stderr
    assert shell.env == before
    assert (await shell.execute("export B=small; export E=$A")).status == 0


@pytest.mark.parametrize(
    "command",
    [
        'true "$A$A$A"',
        "true " + "$A " * 17,
        ("true $A; " * 16).removesuffix("; "),
        ("true $A $A $A | " * 6).removesuffix(" | "),
        'true < "$A$A$A"',
        'echo changed > "$A$A$A"',
    ],
)
async def test_expansion_budget_covers_arguments_groups_pipelines_and_redirections(shell, command):
    for setup in [
        "export A=" + "x" * 512,
        'export A="$A$A"',
        'export A="$A$A"',
        'export A="$A$A"',
    ]:
        assert (await shell.execute(setup)).status == 0
    assert (await shell.execute('true "$A$A"')).status == 0
    result = await shell.execute(command)
    assert result.status == 2 and result.stderr == "bash: expansion limit reached\n"
    assert len(shell.env["A"].encode()) == 4096
    literal = await shell.execute(r"echo '$A' \$A")
    assert literal.status == 0 and literal.stdout == "$A $A\n"


@pytest.mark.parametrize("scenario", ["path", "environment entries", "environment bytes"])
async def test_cd_checks_state_budgets_before_updating_directory(shell, scenario):
    target = "/tmp"
    if scenario == "path":
        target += "/" + "a" * 252
        assert (await shell.execute("mkdir " + target)).status == 0
    elif scenario == "environment entries":
        for index in range(32 - len(shell.env)):
            assert (await shell.execute(f"export F{index}=x")).status == 0
    else:
        total = sum(len(key.encode()) + len(text.encode()) for key, text in shell.env.items())
        index = 0
        while total < 16384:
            key = f"F{index}"
            size = min(900, 16384 - total - len(key))
            assert (await shell.execute(f"export {key}=" + "x" * size)).status == 0
            total += len(key) + size
            index += 1
    before = shell.env.copy()
    result = await shell.execute("cd " + target)
    assert result.status == 1 and result.stderr.startswith("cd: ")
    assert shell.cwd == "/root" and shell.env == before
