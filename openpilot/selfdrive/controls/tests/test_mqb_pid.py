import unittest

from opendbc.car import DT_CTRL, structs
from opendbc.car.vehicle_model import VehicleModel
from opendbc.car.volkswagen.interface import CarInterface
from opendbc.car.volkswagen.values import CAR
from openpilot.cereal import log
from openpilot.selfdrive.controls.lib.latcontrol_pid import LatControlPID


class TestMqbPID(unittest.TestCase):
  def setUp(self):
    self.cp = CarInterface.get_non_essential_params(CAR.SKODA_KODIAQ_MK1)
    self.ci = CarInterface(self.cp)
    self.vm = VehicleModel(self.cp)
    self.params = log.VehicleParameters.new_message()
    self.cs = self.ci.CS.update(self.ci.can_parsers)

  def test_demand(self):
    # Zero desired curvature isolates the proportional term. Freeze integration to sweep exact commands.
    kp = self.cp.lateralTuning.pid.kpV[0]
    for speed in (self.cp.minSteerSpeed + 0.01, 4.95, 5., 20., 35.):
      self.cs.vEgo = speed
      controller = LatControlPID(self.cp, self.ci, DT_CTRL)
      for torque in range(-450, 451):
        self.cs.steeringAngleDeg = -torque / (300 * kp)
        output, _, state = controller.update(True, self.cs, self.vm, self.params, True, 0, False, 0.2)
        self.assertEqual(round(output * 300), max(-450, min(450, torque)))
        self.assertEqual(state.i, 0)

  def test_inactive(self):
    controller = LatControlPID(self.cp, self.ci, DT_CTRL)
    for speed in (0., self.cp.minSteerSpeed, 20.):
      self.cs.vEgo = speed
      self.cs.steeringAngleDeg = -2.
      output, _, state = controller.update(False, self.cs, self.vm, self.params, False, 0, False, 0.2)
      self.assertEqual(output, 0)
      self.assertFalse(state.active)

  def test_integrator(self):
    for speed, pressed, limited in ((4.95, False, False), (20., True, False), (20., False, True), (5., False, False)):
      controller = LatControlPID(self.cp, self.ci, DT_CTRL)
      self.cs.vEgo = speed
      self.cs.steeringPressed = pressed
      self.cs.steeringAngleDeg = -0.5
      _, _, state = controller.update(True, self.cs, self.vm, self.params, limited, 0, False, 0.2)
      self.assertEqual(state.i == 0, speed < 5 or pressed or limited)
      initial_i = state.i
      self.cs.steeringAngleDeg = -1.75
      for _ in range(100):
        _, _, state = controller.update(True, self.cs, self.vm, self.params, limited, 0, False, 0.2)
      self.assertEqual(state.i, initial_i)

  def test_actuator_feedback(self):
    for sign in (-1, 1):
      for speed in (4.95, 5., 20.):
        for magnitude in (315, 350, 450):
          with self.subTest(sign=sign, speed=speed, magnitude=magnitude):
            self.check_feedback(speed, sign * magnitude)

  def check_feedback(self, speed, torque):
    ci = CarInterface(self.cp)
    controller = LatControlPID(self.cp, ci, DT_CTRL)
    cs = ci.CS.update(ci.can_parsers)
    cs.vEgo = speed
    cs.steeringAngleDeg = -torque / (300 * self.cp.lateralTuning.pid.kpV[0])
    ci.CS.out = cs.as_reader()
    cc = structs.CarControl.new_message(latActive=True)
    applied = cc.actuators.as_reader()
    limited = False
    for frame in range(300):
      # card publishes the previous output before applying the pending command.
      reported = applied.torque
      applied, _ = ci.CC.update(cc.as_reader(), ci.CS, int(frame * DT_CTRL * 1e9))
      output, _, state = controller.update(True, cs, self.vm, self.params, limited, 0, False, 0.2)
      cc.actuators.torque = float(output)
      limited = abs(output - reported) > 1e-2
      self.assertEqual(round(output * 300), torque)
      self.assertEqual(state.i, 0)
    self.assertEqual(applied.torqueOutputCan, torque)
    self.assertEqual(state.saturated, abs(torque) == 450 and speed > controller.sat_check_min_speed)
