"""CLI 的冒烟测试：--mock 模式下 info / time / battery 全流程（离线）。"""

from huawei_gt2 import cli


def test_cli_battery_mock(capsys):
    assert cli.main(["--mock", "battery"]) == 0
    out = capsys.readouterr().out
    assert "电量: 85%" in out


def test_cli_time_mock(capsys):
    assert cli.main(["--mock", "time"]) == 0
    out = capsys.readouterr().out
    assert "时间已同步" in out


def test_cli_info_mock(capsys):
    assert cli.main(["--mock", "info"]) == 0
    out = capsys.readouterr().out
    assert "Watch GT 2" in out
    assert "电量" in out
    assert "支持的服务" in out


def test_cli_missing_address():
    # 真实模式缺少地址应直接退出并提示
    try:
        cli.main(["battery"])
    except SystemExit as exc:
        assert "需要 --address" in str(exc)
    else:
        raise AssertionError("应当 SystemExit")
