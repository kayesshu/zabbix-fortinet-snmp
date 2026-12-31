# FortiExtender by SNMP 1.0.1

This patch fixes false high-bandwidth warnings on LTE interfaces. A 101G reported a constant 1,000 bits/s for LTE even when measured throughput exceeded that value. At the default 90% threshold, normal traffic above 900 bits/s could trigger a warning.

- Percentage warnings default to off for interface labels matching `(?i)^lte[0-9]+$`, including `lte1` and `LTE2`.
- Traffic measurements, graphs, packet quality, modem monitoring and Ethernet warnings continue unchanged.
- For a known service limit, use per-interface RX and TX capacities in bits/s and enable the alert for that label. See the [LTE utilization policy](https://github.com/kayesshu/zabbix-fortinet-snmp/blob/fortiextender-v1.0.1/docs/fortiextender.md#lte-utilization-policy).

## Upgrade from 1.0.0

Back up any local customizations. Import `fortiextender.yaml` with **Update existing** enabled for Templates, Discovery rules and Triggers. Keep **Delete missing** off and the host linked. Allow up to an hour for bandwidth rediscovery, plus configuration refresh and a few polls. No server restart is required.

Zabbix 7.4.14 lab testing confirmed LTE alert recovery, continued Ethernet warnings and preservation of all 101 discovered item IDs. The release YAML is identical to the 1.0.1 candidate.

The ZIP also contains FortiSwitch 1.1.0, FortiGate standalone 1.0.0 and FortiAnalyzer VM 1.0.0. Import only the products you monitor.
