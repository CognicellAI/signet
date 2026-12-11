from signet_bridge.cli import parser


def test_cli_aliases_and_original_commands_parse():
    base = ["--dir", "wallet", "--state", "state"]
    parse = parser().parse_args
    assert parse(base + ["bindings"]).binding_action is None
    assert parse(base + ["bindings", "ls"]).binding_action == "ls"
    removed = parse(
        base
        + [
            "bindings",
            "rm",
            "--platform",
            "slack",
            "--channel",
            "c",
            "--user",
            "u",
            "--agent",
            "did:webvh:x:a",
        ]
    )
    assert removed.binding_action == "rm" and removed.user == "u"
    assert parse(base + ["mode", "full"]).value == "full"
    assert parse(base + ["mode", "set", "full"]).set_value == "full"
    new = parse(
        base
        + [
            "start",
            "--platform",
            "slack",
            "--mode",
            "readonly",
            "--ipc-token-file",
            "i",
            "--bot-token-file",
            "b",
            "--app-token-file",
            "a",
        ]
    )
    assert new.platform == "slack" and new.mode == "readonly"
    assert (
        parse(
            base
            + [
                "start-slack",
                "--ipc-token-file",
                "i",
                "--bot-token-file",
                "b",
                "--app-token-file",
                "a",
            ]
        ).command
        == "start-slack"
    )
