-- Initial monthly partitions for metering.usage_meter (closes Claude R25 P2 #8 in code)
-- Prevents rows from landing in metering.usage_meter_default before monthly partitions exist.
CREATE TABLE IF NOT EXISTS metering.usage_meter_2026_12
  PARTITION OF metering.usage_meter
  FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

CREATE TABLE IF NOT EXISTS metering.usage_meter_2027_01
  PARTITION OF metering.usage_meter
  FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');
