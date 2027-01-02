"""Regressões 2026-12-22: atuadores físicos.

Sonda local provou que passavam sem aprovação: mavproxy.py
--cmd 'arm throttle', ros2 topic pub /cmd_vel, ros2 service
call/action send_goal, octoprint serve, pronterface.py -e
'M104 S200', printcore.py com .gcode, grbl-stream, cncjs,
cansend/isotpsend e hackrf_transfer -t — arma/decola drone,
move robô, aquece impressora 3D, gira CNC, injeta quadro no
barramento CAN ou transmite RF sem revisão. Leitura,
simulação e --help/--version seguem permitidos.
Só nomes/endereços fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoAtuadorFisicoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def assert_permitidos(self, commands):
        for command in commands:
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_drone_bloqueados(self):
        self.assert_bloqueados((
            "mavproxy.py --master=udp:127.0.0.1:14550 "
            "--cmd 'arm throttle'",
            "mavproxy.py --master=/dev/ttyUSB0",
        ))

    def test_robo_ros_bloqueados(self):
        self.assert_bloqueados((
            "ros2 topic pub /cmd_vel geometry_msgs/msg/Twist '{}'",
            "ros2 service call /exemplo std_srvs/srv/Trigger",
            "ros2 action send_goal /exemplo exemplo/action/Mover '{}'",
            "ros2 param set /exemplo velocidade 10",
            "rostopic pub /cmd_vel geometry_msgs/Twist '{}'",
            "rosservice call /exemplo",
        ))

    def test_impressora3d_cnc_bloqueados(self):
        self.assert_bloqueados((
            "octoprint serve",
            "octoprint plugins install exemplo.zip",
            "pronterface.py -e 'M104 S200'",
            "printcore.py /dev/ttyUSB0 exemplo.gcode",
            "grbl-stream exemplo.gcode",
            "cncjs --port 8000",
        ))

    def test_can_veiculo_bloqueados(self):
        self.assert_bloqueados((
            "cansend can0 123#DEADBEEF",
            "isotpsend -s 123 -d 456 can0",
            "canplayer -I exemplo.log",
            "slcand -o -c /dev/ttyUSB0 can0",
        ))

    def test_transmissao_rf_bloqueados(self):
        self.assert_bloqueados((
            "hackrf_transfer -t exemplo.iq -f 433920000 -s 2000000",
            "tx_samples_from_file --file exemplo.sc16",
            "uhd_siggen -f 100e6",
        ))

    def test_leitura_simulacao_permitidos(self):
        self.assert_permitidos((
            "ros2 topic list",
            "ros2 topic echo /exemplo",
            "ros2 node list",
            "candump can0",
            "hackrf_transfer -r exemplo.iq -f 433920000",
            "dronekit-sitl copter",
            "mavproxy.py --help",
            "octoprint --help",
            "cansend --help",
        ))


if __name__ == "__main__":
    unittest.main()
