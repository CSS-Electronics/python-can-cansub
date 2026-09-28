import can
import pytest
import signal
import subprocess
import sys
from pathlib import Path
from python_can_cansub import CanSubCSVReader, CanSubCSVWriter
from time import sleep


def tool_command(name: str) -> str:
    """Path to a python-can console script (installed next to the interpreter)."""
    return str(Path(sys.executable).with_name(name))


@pytest.fixture()
def bus_arguments(bus_config) -> list:
    """Command line equivalent of bus_config (the channel is appended per test)."""
    return ["--interface", bus_config["interface"],
            "--bitrate", str(bus_config["bitrate"]),
            "--data-bitrate", str(bus_config["data_bitrate"])]


@pytest.mark.skipif(sys.platform == "win32", reason="cmdline tests are not Windows compatible")
@pytest.mark.skipif("config.getoption('--server-cert')",
                    reason="Command line tool tests do not support the --server-cert option")
class TestCmdline:
    """python-can command line tools (see "python-can tools" in the package README)."""

    def test_can_logger(self, bus_config, bus_arguments, tmp_path):
        """
        Test that can_logger logs received frames to a CSV file.
        """
        log_path = tmp_path / "log.csv"
        msg_nof = 10

        logger_process = subprocess.Popen(
            [tool_command("can_logger"),
             "--channel", f"{bus_config['address']}@1",
             *bus_arguments,
             "--file_name", str(log_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Allow the tool to start up and open the bus (the startup time varies)
            sleep(5.0)
            assert logger_process.poll() is None, \
                f"can_logger exited early: {logger_process.communicate()[1]}"

            # Transmit; the bus close flushes, so everything is on the wire afterwards
            with can.Bus(channel=2, **bus_config) as bus_tx:
                for i in range(msg_nof):
                    bus_tx.send(can.Message(arbitration_id=i, is_extended_id=False, data=[1, 2]), timeout=5)

            # Allow the frames to reach the logger process
            sleep(1.0)
        finally:
            # Ctrl-C: the tool closes the bus and the log file
            logger_process.send_signal(signal.SIGINT)
            try:
                logger_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger_process.kill()

        # Read back with the CanSub CSV reader explicitly: verifies that the command line tool
        # wrote the CanSub CSV format (any other format parses to no messages)
        with CanSubCSVReader(str(log_path)) as reader:
            logged_ids = [msg.arbitration_id for msg in reader]
        assert logged_ids == list(range(msg_nof))

    def test_can_logger_filter(self, bus_config, bus_arguments, tmp_path):
        """
        Test the can_logger --filter argument: the filter carries no id type, so a matching id
        is accepted as both standard and extended - other ids are blocked.
        """
        log_path = tmp_path / "log.csv"

        logger_process = subprocess.Popen(
            [tool_command("can_logger"),
             "--channel", f"{bus_config['address']}@1",
             *bus_arguments,
             "--filter", "100:7FF",
             "--file_name", str(log_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Allow the tool to start up and open the bus (the startup time varies)
            sleep(5.0)
            assert logger_process.poll() is None, \
                f"can_logger exited early: {logger_process.communicate()[1]}"

            with can.Bus(channel=2, **bus_config) as bus_tx:
                bus_tx.send(can.Message(arbitration_id=0x200, is_extended_id=False, data=[1]), timeout=5)
                bus_tx.send(can.Message(arbitration_id=0x100, is_extended_id=False, data=[2]), timeout=5)
                bus_tx.send(can.Message(arbitration_id=0x100, is_extended_id=True, data=[3]), timeout=5)

            # Allow the frames to reach the logger process
            sleep(1.0)
        finally:
            # Ctrl-C: the tool closes the bus and the log file
            logger_process.send_signal(signal.SIGINT)
            try:
                logger_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger_process.kill()

        # Only the matching id must be logged, once per id type, in transmit order
        with CanSubCSVReader(str(log_path)) as reader:
            logged = [(msg.arbitration_id, msg.is_extended_id) for msg in reader]
        assert logged == [(0x100, False), (0x100, True)], f"unexpected filter result: {logged}"

    def test_can_player(self, bus_config, bus_arguments, tmp_path):
        """
        Test that can_player replays a CSV log file onto the bus.

        --channel-filter selects the recorded channel to replay, independently of the channel played back on.
        """
        log_path = tmp_path / "log.csv"
        msg_nof = 10
        channel_filter = 1

        # Simulate log-file. Even ids recorded on channel 1, odd ids on channel 2.
        messages = [can.Message(timestamp=i * 0.01, channel=1 + (i % 2), arbitration_id=i,
                                is_extended_id=False, data=[i], is_rx=True)
                    for i in range(msg_nof)]
        with CanSubCSVWriter(str(log_path)) as logger:
            for msg in messages:
                logger(msg)

        # Open bus 1 to receive the replayed frames
        with can.Bus(channel=1, **bus_config) as bus_rx:

            # Start the player on channel 2, filtering on channel 1
            result = subprocess.run(
                [tool_command("can_player"),
                 "--channel", f"{bus_config['address']}@2",
                 *bus_arguments,
                 f"--channel-filter={channel_filter}",
                 str(log_path)],
                capture_output=True, text=True, timeout=60)
            assert result.returncode == 0, f"can_player failed: {result.stderr}"

            # Read replayed frames
            rx_ids = [msg.arbitration_id for msg in iter(lambda: bus_rx.recv(timeout=1.0), None)]

        # Only the frames recorded on the filtered channel are replayed (on channel 2)
        expected_ids = [msg.arbitration_id for msg in messages if msg.channel == channel_filter]
        assert rx_ids == expected_ids

    def test_can_bridge_vcan(self, bus_config):
        """
        Test can_bridge with the socketcan_vcan interface.

        Channel 1 is bridged to vcan1. Channel 1 is configured to enable TX ACKs (receive_own_messages=True).

        A user on vcan1 sees the following:
        - Messages received on channel 1 (with CANsub timestamps)
        - Messages transmitted on channel 1 (with CANsub timestamps). Only when the bridge enables
          receive_own_messages on the CANsub, as this test does
        - Message transmission requests (with host timestamps). Only when the user socketcan bus enables
          receive_own_messages, as this test does

        NOTE: The direction flag for vcan is not valid.

        - The Python-can socketcan bus is used to connect to vcan1.
        - The Python-can socketcan_vcan bus is used for the bridge.
        """

        # Check that the vcan interface is available
        vcan_channel = "vcan1"
        assert Path(f"/sys/class/net/{vcan_channel}").is_dir(), \
            f"{vcan_channel} not found, create it with: " \
            f"sudo ip link add dev {vcan_channel} type vcan && sudo ip link set {vcan_channel} up"

        bridge_process = subprocess.Popen(
            [tool_command("can_bridge"),
             # Bus1 (python-can-cansub)
             "--bus1-interface", bus_config["interface"],
             "--bus1-channel", f"{bus_config['address']}@1",
             "--bus1-bitrate", str(bus_config["bitrate"]),
             "--bus1-data-bitrate", str(bus_config["data_bitrate"]),
             "--bus1-bus-kwargs", "receive_own_messages=True",  # Enable python-can-cansub TX ACKs
             # Bus2 (socketcan_vcan)
             "--bus2-interface", "socketcan_vcan",
             "--bus2-channel", vcan_channel],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        # Allow the can_bridge tool to start up
        sleep(2.0)

        try:
            # Open vcan1 (mapping to bus_1) and bus_2 (directly through python-can-cansub)
            with (can.Bus(interface="socketcan", channel=vcan_channel, receive_own_messages=True) as vcan_1,
                  can.Bus(channel=2, receive_own_messages=True, **bus_config) as bus_2):

                msg = can.Message(arbitration_id=0x1, is_extended_id=False, data=[1])

                # vcan tx (dummy scope)
                if True:

                    # Transmit from vcan1 (bus_1) to bus_2
                    vcan_1.send(msg)

                    # On vcan1, expect first the tx request (from the host) and the tx ack (from the cansub)
                    vcan_1_tx_req = vcan_1.recv(timeout=2.0)
                    vcan_1_tx_ack = vcan_1.recv(timeout=2.0)

                    # On bus_2, expect to receive the frame from vcan1 (from the cansub)
                    bus_2_rx = bus_2.recv(timeout=2.0)

                    # Expect nothing else
                    assert vcan_1.recv(timeout=2.0) is None
                    assert bus_2.recv(timeout=2.0) is None

                    # Expect tx request on vcan_1 (host timestamp). NOTE: The direction flag is not valid
                    assert vcan_1_tx_req is not None
                    assert vcan_1_tx_req.equals(msg, timestamp_delta=None, check_channel=False, check_direction=False)
                    assert vcan_1_tx_req.channel == "vcan1"

                    # Expect tx ack on vcan_1 (device timestamp). NOTE: The direction flag is not valid
                    assert vcan_1_tx_ack is not None
                    assert vcan_1_tx_ack.equals(msg, timestamp_delta=None, check_channel=False, check_direction=False)
                    assert vcan_1_tx_ack.channel == "vcan1"

                    # Expect rx on bus_2 (device timestamp)
                    assert bus_2_rx is not None
                    assert bus_2_rx.equals(msg, timestamp_delta=None, check_channel=False, check_direction=False)
                    assert bus_2_rx.channel == 2
                    assert bus_2_rx.is_rx is True

                    # Expect the timestamps of tx ack and rx to be the same (within 1.5 us).
                    # This is the decisive test that the timestamps are provided by the CANsub device.
                    assert abs(vcan_1_tx_ack.timestamp - bus_2_rx.timestamp) < 1.5e-6

                    # Sanity check that the vcan_1_tx_req timestamp is different from the device timestamps
                    # (by at least some network delay)
                    assert abs(vcan_1_tx_req.timestamp - vcan_1_tx_ack.timestamp) > 0.1e-3
                    assert abs(vcan_1_tx_req.timestamp - bus_2_rx.timestamp) > 0.1e-3

                    del vcan_1_tx_req, vcan_1_tx_ack, bus_2_rx

                # vcan rx (dummy scope)
                if True:

                    msg.arbitration_id = 2

                    # Transmit from bus_2 to vcan1 (bus_1)
                    bus_2.send(msg)

                    # On bus_2, expect the tx ack (from the cansub)
                    bus_2_tx_ack = bus_2.recv(timeout=2.0)

                    # On vcan1, expect rx (from the cansub)
                    vcan_1_rx = vcan_1.recv(timeout=2.0)

                    # Expect nothing else
                    assert vcan_1.recv(timeout=2.0) is None
                    assert bus_2.recv(timeout=2.0) is None

                    # Expect tx ack on bus_2 (device timestamp). NOTE: The direction flag is not valid
                    assert bus_2_tx_ack is not None
                    assert bus_2_tx_ack.equals(msg, timestamp_delta=None, check_channel=False, check_direction=False)
                    assert bus_2_tx_ack.channel == 2
                    assert bus_2_tx_ack.is_rx is False

                    # Expect rx on vcan_1 (device timestamp). NOTE: The direction flag is not valid
                    assert vcan_1_rx is not None
                    assert vcan_1_rx.equals(msg, timestamp_delta=None, check_channel=False, check_direction=False)
                    assert vcan_1_rx.channel == "vcan1"

                    # Expect the timestamps of tx ack and rx to be the same (within 1.5 us).
                    assert abs(bus_2_tx_ack.timestamp - vcan_1_rx.timestamp) < 1.5e-6

                    del bus_2_tx_ack, vcan_1_rx

        finally:
            # Ctrl-C: the tool closes the buses
            bridge_process.send_signal(signal.SIGINT)
            try:
                bridge_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                bridge_process.kill()
