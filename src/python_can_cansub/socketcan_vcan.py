import can
import socket
import struct
import time
from typing import Optional
from can.interfaces.socketcan.socketcan import SocketcanBus, build_can_frame

# Socket option and control message numbers (asm-generic/socket.h)
SO_TXTIME = 61
SCM_TXTIME = SO_TXTIME


class SocketcanVcanBus(SocketcanBus):
    """
    SocketCAN bus for virtual interfaces (``vcan``) that sends messages with their own timestamps.

    By default, a message sent on a vcan is timestamped by the kernel with the time of sending. This class
    instead passes ``msg.timestamp`` along with the message (``SO_TXTIME``/``SCM_TXTIME``), and the receivers
    on the vcan see it as the timestamp of the message.

    WARNING: Providing the timestamp of a message this way is not a documented use.
    Kernels older than Linux 5.19 ignore the timestamp, and a future kernel can do the same. Use with vcan only.

    Messages sent with ``send_periodic`` carry the time of sending.
    """

    @staticmethod
    def _detect_available_configs():
        raise NotImplementedError()

    def __init__(self, channel: str = "", **kwargs) -> None:
        super().__init__(channel, **kwargs)

        # Enable SO_TXTIME. The clock is declared as CLOCK_MONOTONIC, which needs no privileges.
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, SO_TXTIME, struct.pack("=iI", time.CLOCK_MONOTONIC, 0))
        except OSError as error:
            self.shutdown()
            raise can.exceptions.CanInitializationError(
                f"Failed to enable SO_TXTIME: {error.strerror}", error.errno) from error

    def send(self, msg: can.Message, timeout: Optional[float] = None) -> None:
        """
        Transmit a message on the vcan, with ``msg.timestamp`` as its timestamp. A message without a timestamp (0)
        is sent as by ``SocketcanBus``, with the time of sending.

        :param msg: A message object.
        :param timeout: Passed on to ``SocketcanBus`` for a message without a timestamp, ignored otherwise
            (a vcan never blocks).
        :raises ~can.exceptions.CanError: if the message could not be written, or its timestamp cannot be
            represented (negative, NaN, infinite or too large).
        """

        # Is message timestamp provided?
        if not msg.timestamp:
            # No, send using SocketcanBus
            super().send(msg, timeout)
        else:
            # Yes, add timestamp information

            # Encode the message as a kernel CAN frame (struct can_frame or canfd_frame)
            data = build_can_frame(msg)

            try:
                # The timestamp in nanoseconds, as a control message
                timestamp_data = struct.pack("=Q", round(msg.timestamp * 1_000_000_000))
                ancillary_data = [(socket.SOL_SOCKET, SCM_TXTIME, timestamp_data)]

                # Send the message (like SocketcanBus.send)
                if self.channel == "" and msg.channel:
                    self.socket.sendmsg([data], ancillary_data, 0, (str(msg.channel),))
                else:
                    self.socket.sendmsg([data], ancillary_data)

            except (ValueError, OverflowError, struct.error) as error:
                raise can.CanOperationError(f"Invalid timestamp: {msg.timestamp}") from error
            except OSError as error:
                raise can.CanOperationError(f"Failed to transmit: {error.strerror}", error.errno) from error
