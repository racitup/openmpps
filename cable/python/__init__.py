"""
openmpps.cable.python - pure-Python Cable implementations (no hardware DLL).

These subclass cable.Cable, so they drop into any cable_provider in place of an
MPPSCable. uds_ecu.UdsEcu / sim_8ds.Sim8DS are ECU *server* simulations: the bridge
(e.g. server.io_terminal) frames ISO-TP/CAN and hands them plain service bytes, and
they answer as the ECU - including a SecurityAccess seed/key oracle for harvesting.
"""
from .uds_ecu import UdsEcu, SecurityLevel, EcuNrc
from .sim_8ds import Sim8DS, Sim8DSOracle, structured_seeds

__all__ = ["UdsEcu", "SecurityLevel", "EcuNrc", "Sim8DS", "Sim8DSOracle",
           "structured_seeds"]
