"""Stand-alone Python ECU drivers (reverse-engineered from the MPPS .Drv/.dll set).

Each module here defines a module-level ``DRIVER = EcuDriver(...)`` (see base.py).
``base.discover()`` enumerates them, ``base.rows()`` / ``base.driver_options()``
give the UI the same data it used to read from DataBase.ini / DataBase.json.
"""
