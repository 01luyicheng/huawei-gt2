"""hwgt2 命令行入口：scan / info / time / battery。

--mock 演示模式：使用内置 MockWatch（内存模拟手表）完整走一遍握手与
命令流程，不需要真实蓝牙设备；不带 --mock 则走真实 bleak 路径
（当前未实测，见 README 状态矩阵）。
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from .client import ClientConfig, Gt2Client
from .crypto import AuthVersion
from .mock_device import MockWatch
from .rfcomm import RfcommTransport
from .services.device_config import DateFormat, TimeFormat
from .transport import BaseTransport, BleakTransport, MockTransport, scan_devices


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--mock", action="store_true", help="使用内置模拟手表（离线演示）")
    common.add_argument("--address", help="手表蓝牙地址（Linux 下为 MAC，如 6C:B7:49:XX:XX:XX）")
    common.add_argument("--name", help="手表蓝牙名称（先扫描解析地址）")
    common.add_argument(
        "--key",
        help="连接密钥（32 位十六进制）；官方 App 由 17 位华为账号 ID 派生 [真机验证]",
    )
    common.add_argument("--client-mac", default="AA:BB:CC:DD:EE:FF", help="本机蓝牙 MAC（协议字段用）")
    common.add_argument("--device-mac", default="00:00:00:00:00:00", help="手表 MAC（绑定密钥派生用）")
    common.add_argument(
        "--transport",
        choices=["bleak", "rfcomm"],
        default=None,
        help="传输层：rfcomm = 经典蓝牙 RFCOMM（GT 2 实际走的链路，推荐）；bleak = BLE GATT（对比）",
    )

    parser = argparse.ArgumentParser(
        prog="hwgt2",
        parents=[common],
        description="华为 Watch GT 2 Linux 命令行客户端（LPv2 私有协议）",
    )
    parser.add_argument("--debug", action="store_true", help="开启调试日志")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="扫描附近的华为手表（BLE 发现；GT 2 经典蓝牙通常不可见）")
    p_scan.add_argument("--timeout", type=float, default=5.0, help="扫描时长（秒）")

    sub.add_parser("diag", help="RFCOMM 真机诊断：SDP → 连接 → 握手 → 设备信息")

    sub.add_parser("info", help="握手并显示产品信息 / 电量 / 服务")

    p_time = sub.add_parser("time", help="同步当前时间到手表")
    p_time.add_argument("--date-format", type=int, choices=[1, 2, 3], default=1, help="日期格式（默认 1=年月日）")
    p_time.add_argument("--time-format", type=int, choices=[1, 2], default=2, help="时间制式（默认 2=24 小时）")

    sub.add_parser("battery", help="查询电量")

    p_weather = sub.add_parser("weather", help="拉取天气并推送到手表（--mock 离线演示）")
    p_weather.add_argument("--lat", type=float, required=True, help="纬度（-90..90）")
    p_weather.add_argument("--lon", type=float, required=True, help="经度（-180..180）")
    p_weather.add_argument(
        "--provider",
        choices=["open-meteo", "qweather"],
        default="open-meteo",
        help="天气数据源（默认 open-meteo，免费无需 key）",
    )
    p_weather.add_argument("--qweather-key", default=None, help="和风天气 API Key（provider=qweather 时）")

    p_fit = sub.add_parser("fitness", help="同步健康数据并写入 SQLite（--mock 离线演示）")
    p_fit.add_argument("--db", default=None, help="SQLite 数据库路径（缺省不落盘，仅打印）")
    return parser


def _parse_key(value: str | None):
    if value is None:
        return None
    try:
        return bytes.fromhex(value.replace(" ", ""))
    except ValueError:
        raise SystemExit(f"密钥格式错误（应为 32 位十六进制）: {value!r}") from None


def _client_config_from_args(args: argparse.Namespace) -> ClientConfig:
    return ClientConfig(
        key=_parse_key(args.key),
        client_mac=args.client_mac,
        device_mac=args.device_mac,
    )


def _make_transport(args: argparse.Namespace, prefer: str = "bleak") -> BaseTransport:
    """由 --address/--name/--transport 构造真实传输层。

    prefer：未显式指定 --transport 时的默认值（bleak 对 info/time/battery，rfcomm 对 diag）。
    """
    identifier = args.address or args.name
    if not identifier:
        raise SystemExit("真实连接需要 --address 或 --name（先运行 hwgt2 scan）")
    mode = args.transport or prefer
    if mode == "rfcomm":
        return RfcommTransport(identifier)
    return BleakTransport(identifier)


def _make_client(args: argparse.Namespace) -> tuple[Gt2Client, MockWatch | None]:
    """按 --mock 与地址/名称参数构造 (客户端, 模拟手表)。"""
    config = _client_config_from_args(args)
    watch: MockWatch | None = None
    transport: BaseTransport
    if args.mock:
        if args.key is None:
            # 演示模式：给一个固定密钥，保证两端一致
            config.key = bytes.fromhex("00" * 16)
        watch = MockWatch(
            key=config.key,
            device_mac=args.device_mac if args.device_mac != "00:00:00:00:00:00" else "6C:B7:49:11:22:33",
            auth_version=AuthVersion.V2,
            use_gcm=False,
        )
        # 客户端传输端与模拟手表自带的设备端配对
        client_transport = MockTransport("client")
        client_transport.pair(watch.transport)
        transport = client_transport
    else:
        transport = _make_transport(args)
    # GT 2 走经典蓝牙 RFCOMM：LPv2 层不做绑定，命令以明文发送（链路层已由蓝牙配对加密）。
    if isinstance(transport, RfcommTransport):
        config.skip_bond = True
        config.skip_encryption = True
    return Gt2Client(transport, config), watch


async def _cmd_scan(args: argparse.Namespace) -> int:
    if args.mock:
        print("模拟模式下无法扫描：--mock 用于离线演示 info/time/battery。")
        return 1
    devices = await scan_devices(timeout=args.timeout)
    if not devices:
        print("未发现带华为服务的设备。")
        return 0
    for d in devices:
        rssi = f"{d.rssi:>4} dBm" if d.rssi is not None else "  --  "
        print(f"{d.address}  {rssi}  {d.name or '<未命名>'}")
    return 0


async def _cmd_diag(args: argparse.Namespace) -> int:
    """RFCOMM 真机诊断：SDP channel 解析 → 连接 → 握手 → 电量，分步打印结果。"""
    print("== 阶段 1/4：构造传输层（RFCOMM）...")
    transport = _make_transport(args, prefer="rfcomm")
    config = _client_config_from_args(args)
    # GT 2 走经典蓝牙 RFCOMM：LPv2 层不做绑定，命令明文发送（链路层已由蓝牙配对加密）。
    if isinstance(transport, RfcommTransport):
        config.skip_bond = True
        config.skip_encryption = True
    print("   传输层构造完成")
    print("== 阶段 2/4：传输层 connect（SDP → RFCOMM socket）...")
    client = Gt2Client(transport, config)
    try:
        await client.connect()
        print("   ✅ 传输层已连接")
    except Exception as exc:  # noqa: BLE001
        print(f"   ❌ 传输层连接失败: {type(exc).__name__}: {exc}")
        return 1
    print("== 阶段 3/4：握手（1/1 → 1/19；RFCOMM/BR 模式跳过绑定）...")
    try:
        await client.handshake()
        print("   ✅ 握手完成，进入 READY")
    except Exception as exc:  # noqa: BLE001
        print(f"   ❌ 握手失败: {type(exc).__name__}: {exc}")
        await client.disconnect()
        return 1
    print("== 阶段 4/4：设备信息 / 电量 / 支持的服务...")
    info = await client.get_product_info()
    battery = await client.get_battery_level()
    services = await client.get_supported_services()
    print("== 诊断完成 ✅ ==")
    print(f"  设备名称:   {info.device_name}")
    print(f"  产品型号:   {info.product_model}")
    print(f"  电量:       {battery}%")
    print(f"  支持的服务: {[hex(s) for s in services]}")
    await client.disconnect()
    return 0


async def _cmd_info(args: argparse.Namespace) -> int:
    client, _watch = _make_client(args)
    await client.connect()
    await client.handshake()
    info = await client.get_product_info()
    battery = await client.get_battery_level()
    services = await client.get_supported_services()
    print("== 设备信息 ==")
    print(f"  设备名称:    {info.device_name}")
    print(f"  产品型号:    {info.product_model}")
    print(f"  固件版本:    {info.software_version}")
    print(f"  硬件版本:    {info.hardware_version}")
    print(f"  序列号:      {info.serial_number}")
    print(f"  产品类型:    {info.product_type}")
    print(f"  区域代码:    {info.region_code}")
    print(f"  电量:        {battery}%")
    print(f"  支持的服务:  {[hex(s) for s in services]}")
    print(f"  链路参数:    auth v{int(client.auth_version)}, max_frame={client.config.max_frame_size}")
    await client.disconnect()
    return 0


async def _cmd_time(args: argparse.Namespace) -> int:
    client, _watch = _make_client(args)
    await client.connect()
    await client.handshake()
    echo = await client.set_time()
    await client.set_date_format(DateFormat(args.date_format), TimeFormat(args.time_format))
    print(f"时间已同步（设备回显时间戳: {echo}）")
    await client.disconnect()
    return 0


async def _cmd_battery(args: argparse.Namespace) -> int:
    client, _watch = _make_client(args)
    await client.connect()
    await client.handshake()
    battery = await client.get_battery_level()
    print(f"电量: {battery}%")
    await client.disconnect()
    return 0


async def _cmd_weather(args: argparse.Namespace) -> int:
    from .weather import get_provider  # noqa: PLC0415

    # 拉取天气（真实 HTTP；--mock 时用假数据）
    if args.mock:
        from .services.weather import WeatherSpec  # noqa: PLC0415

        spec = WeatherSpec(
            timestamp=1700000000,
            location="Mock City",
            current_temperature=22.5,
            feels_like=21.0,
            humidity=60,
            today_high=25.0,
            today_low=15.0,
            wind_speed=12.0,
            wind_direction=180,
            source="mock",
        )
    else:
        cfg = {"key": args.qweather_key} if args.provider == "qweather" else {}
        provider = get_provider(args.provider, **cfg)
        spec = provider.get_weather(args.lat, args.lon)

    client, _watch = _make_client(args)
    await client.connect()
    await client.handshake()
    result = await client.push_weather(spec)
    print("== 天气已推送 ==")
    print(f"  数据源:     {spec.source or args.provider}")
    print(f"  地点:       {spec.location}")
    print(f"  当前温度:   {spec.current_temperature}°C  体感: {spec.feels_like}°C")
    print(f"  今日:       {spec.today_low}~{spec.today_high}°C  湿度: {spec.humidity}%")
    print(f"  逐小时:     {len(result.get('forecast', {}).get('hourly', []))} 条")
    print(f"  每日:       {len(result.get('forecast', {}).get('daily', []))} 条")
    await client.disconnect()
    return 0


async def _cmd_fitness(args: argparse.Namespace) -> int:
    client, _watch = _make_client(args)
    await client.connect()
    await client.handshake()
    data = await client.sync_fitness()
    today = data["today"]
    user = data["user"]
    hr = today.heart_rate.rate if today.heart_rate else None
    print("== 健康数据 ==")
    if user is not None:
        print(
            f"  用户:       身高={getattr(user, 'height', '-')} "
            f"体重={getattr(user, 'weight', '-')} 年龄={getattr(user, 'age', '-')}"
        )
    else:
        print("  用户:       （权限受限，未获取）")
    print(f"  今日步数:   {today.total_steps}")
    print(f"  今日卡路里: {today.total_calories} kcal")
    print(f"  今日距离:   {today.total_distance}")
    print(f"  最近心率:   {hr if hr is not None else '-'} bpm")
    print(f"  TruSleep:   {data['tru_sleep']}")
    print(f"  心率监测:   {data['hr_monitor']}")
    if args.db:
        from datetime import date

        from .storage import HealthStore  # noqa: PLC0415

        store = HealthStore(args.db)
        store.upsert_daily_totals(
            date=str(date.today()),
            total_steps=today.total_steps,
            total_calories=today.total_calories,
            total_distance=today.total_distance,
            heart_rate=today.heart_rate.rate if today.heart_rate else None,
        )
        if today.heart_rate and today.heart_rate.time is not None:
            store.upsert_heart_rate(
                ts=int(today.heart_rate.time.timestamp()),
                rate=today.heart_rate.rate,
                source="fitness",
            )
        store.close()
        print(f"  已写入数据库: {args.db}")
    await client.disconnect()
    return 0


async def _run(args: argparse.Namespace) -> int:
    if args.command == "scan":
        return await _cmd_scan(args)
    if args.command == "diag":
        return await _cmd_diag(args)
    if args.command == "info":
        return await _cmd_info(args)
    if args.command == "time":
        return await _cmd_time(args)
    if args.command == "battery":
        return await _cmd_battery(args)
    if args.command == "weather":
        return await _cmd_weather(args)
    if args.command == "fitness":
        return await _cmd_fitness(args)
    raise AssertionError(f"未知子命令: {args.command}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
