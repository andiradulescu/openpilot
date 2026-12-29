from openpilot.common.test import OpenpilotTestCase
from openpilot.common.parameterized import parameterized

from openpilot.cereal import log
from opendbc.car.structs import car
from opendbc.car.car_helpers import interfaces
from opendbc.car.honda.values import CAR as HONDA
from opendbc.car.toyota.values import CAR as TOYOTA
from opendbc.car.nissan.values import CAR as NISSAN
from opendbc.car.gm.values import CAR as GM
from opendbc.car.volkswagen.values import CAR as VOLKSWAGEN
from opendbc.car.vehicle_model import VehicleModel
from openpilot.common.realtime import DT_CTRL
from openpilot.selfdrive.controls.lib.latcontrol_pid import LatControlPID
from openpilot.selfdrive.controls.lib.latcontrol_torque import LatControlTorque
from openpilot.selfdrive.controls.lib.latcontrol_angle import LatControlAngle
from openpilot.selfdrive.controls.lib.latcontrol_curvature import LatControlCurvature


class TestLatControl(OpenpilotTestCase):

  @parameterized.expand([(-1,), (1,)])
  def test_mqb_pid_saturation(self, sign):
    car_name = VOLKSWAGEN.SKODA_KODIAQ_MK1
    CarInterface = interfaces[car_name]
    CP = CarInterface.get_non_essential_params(car_name)
    controller = LatControlPID(CP.as_reader(), CarInterface(CP), DT_CTRL)
    VM = VehicleModel(CP)
    CS = car.CarState.new_message(vEgo=20.)
    params = log.VehicleParameters.new_message()

    # At zero desired curvature the Kodiaq's proportional gain is 0.6 per degree.
    for angle, torque, saturated in ((1.75, 315, False), (2., 350, True)):
      CS.steeringAngleDeg = -sign * angle
      for _ in range(100):
        output, _, lac_log = controller.update(True, CS, VM, params, False, 0, False, 0.2)
      assert round(output * 300) == sign * torque
      assert lac_log.i == 0
      assert lac_log.saturated == saturated

  @parameterized.expand([(-1, 4.95, False, False), (1, 4.95, False, False),
                         (-1, 20., True, False), (1, 20., True, False),
                         (-1, 20., False, True), (1, 20., False, True)])
  def test_mqb_pid_extension_disabled(self, sign, v_ego, pressed, safety_limited):
    car_name = VOLKSWAGEN.SKODA_KODIAQ_MK1
    CarInterface = interfaces[car_name]
    CP = CarInterface.get_non_essential_params(car_name)
    controller = LatControlPID(CP.as_reader(), CarInterface(CP), DT_CTRL)
    VM = VehicleModel(CP)
    CS = car.CarState.new_message(vEgo=v_ego, steeringPressed=pressed)
    params = log.VehicleParameters.new_message()

    CS.steeringAngleDeg = -sign * 2.0
    for _ in range(20):
      output, _, lac_log = controller.update(True, CS, VM, params, safety_limited, 0, False, 0.2)
    assert round(output * 300) == sign * 300
    assert not lac_log.saturated

  @parameterized.expand([(HONDA.HONDA_CIVIC, LatControlPID), (TOYOTA.TOYOTA_RAV4, LatControlTorque),
                         (NISSAN.NISSAN_LEAF, LatControlAngle), (GM.CHEVROLET_BOLT_EUV, LatControlTorque),
                         (VOLKSWAGEN.VOLKSWAGEN_ID4_MK2, LatControlCurvature)])
  def test_saturation(self, car_name, controller):
    CarInterface = interfaces[car_name]
    CP = CarInterface.get_non_essential_params(car_name)
    CI = CarInterface(CP)
    VM = VehicleModel(CP)

    controller = controller(CP.as_reader(), CI, DT_CTRL)

    CS = car.CarState.new_message()
    CS.vEgo = 30
    CS.steeringPressed = False

    params = log.VehicleParameters.new_message()

    # Saturate for curvature limited and controller limited
    for _ in range(1000):
      _, _, lac_log = controller.update(True, CS, VM, params, False, 0, True, 0.2)
    assert lac_log.saturated

    for _ in range(1000):
      _, _, lac_log = controller.update(True, CS, VM, params, False, 0, False, 0.2)
    assert not lac_log.saturated

    for _ in range(1000):
      _, _, lac_log = controller.update(True, CS, VM, params, False, 1, False, 0.2)
    assert lac_log.saturated
