import logging

from main.core.contracts import HostServiceProfile

logger = logging.getLogger(__name__)


# locations that are unblocked at the perimeter FW per service profile
HTTP_LOCATIONS = {
    ('general', 'ip'),
    ('general', 'tcp'),
    ('80',      'tcp'),
    ('443',     'tcp'),
}

SSH_LOCATIONS = {
    ('general', 'ip'),
    ('general', 'tcp'),
    ('22',      'tcp'),
}

# these services are always blocked at perimeter FW, so if a vulnerability
# matches a service there is no risk of exposure for multipurpose hosts
# NOTE: depends on FW configuration
PERIMETER_BLOCKED_LOCATIONS = {
    # Services in 'in-deny-srv-grp'
    ('270217', 'tcp'),  # 27017-tcp
    ('67', 'tcp'),  # bootps-tcp
    ('67', 'udp'),  # bootps-udp
    ('19', 'tcp'),  # chargen-tcp
    ('19', 'udp'),  # chargen-udp
    ('53', 'tcp'),  # domain-tcp
    ('53', 'udp'),  # domain-udp
    ('23', 'tcp'),  # port-23-tcp
    ('111', 'tcp'),  # port-111-tcp
    ('111', 'udp'),  # port-111-udp
    ('139', 'tcp'),  # port-139-tcp
    ('139', 'udp'),  # port-139-udp
    ('389', 'tcp'),  # port-389-tcp-ldap
    ('445', 'tcp'),  # port-445-tcp
    ('445', 'udp'),  # port-445-udp
    ('515', 'tcp'),  # port-515-tcp
    ('631', 'tcp'),  # port-631-tcp
    ('636', 'tcp'),  # port-636-tcp-ldap
    ('1801', 'tcp'),  # port-1801-tcp-msmq
    ('9100', 'tcp'),  # printer-pdl-data-stream-tcp
    ('9101', 'tcp'),
    ('9102', 'tcp'),
    ('9103', 'tcp'),
    ('9104', 'tcp'),
    ('9105', 'tcp'),
    ('9106', 'tcp'),
    ('9107', 'tcp'),
    ('9108', 'tcp'),
    ('9109', 'tcp'),
    ('9100', 'udp'),  # printer-pdl-data-stream-udp
    ('9101', 'udp'),
    ('9102', 'udp'),
    ('9103', 'udp'),
    ('9104', 'udp'),
    ('9105', 'udp'),
    ('9106', 'udp'),
    ('9107', 'udp'),
    ('9108', 'udp'),
    ('9109', 'udp'),
    ('25', 'tcp'),  # smtp-tcp
    ('25', 'udp'),  # smtp-udp
    ('135', 'tcp'),  # tcp-135
    ('3389', 'tcp'),  # tcp-3389
    ('3389', 'udp'),  # udp-3389
    ('5000', 'tcp'),  # upnp-tcp
    ('5000', 'udp'),  # upnp-udp
    # Applications in 'in-deny-app-grp'
    ('138', 'udp'),  # netbios-dg
    ('137', 'udp'),  # netbios-ns
    ('137', 'tcp'),
    ('139', 'tcp'),  # netbios-ss
    ('19', 'tcp'),  # chargen
    ('19', 'udp'),
    ('67', 'tcp'),  # dhcp
    ('67', 'udp'),
    ('68', 'tcp'),
    ('68', 'udp'),
    ('53', 'udp'),  # dns
    ('53', 'tcp'),
    ('631', 'tcp'),  # ipp
    ('515', 'tcp'),  # lpd
    ('1433', 'tcp'),  # mssql-db
    ('1433', 'udp'),
    ('1434', 'udp'),  # mssql-mon
    ('123', 'udp'),  # ntp
    ('25', 'tcp'),  # smtp
    ('161', 'udp'),  # snmp
    ('162', 'udp'),  # snmp-trap
    ('9100', 'tcp'),  # hp-jetdirect
    ('1900', 'udp'),  # ssdp
    ('9200', 'tcp'),  # elastic-search
    ('6379', 'tcp'),  # redis
    ('27017', 'tcp'),  # mongodb
    ('445', 'tcp'),  # ms-ds-smb
    ('139', 'tcp'),
    ('23', 'tcp'),  # telnet
    ('3389', 'tcp'),  # ms-rdp
    ('3389', 'udp'),
    ('1503', 'tcp'),  # t.120
    ('389', 'tcp'),  # ldap
    ('636', 'tcp'),
    # exclude other locations
    ('package', ''),
}


def is_exposed(profile: HostServiceProfile, port: str, proto: str) -> bool:
    """
    Check if a location of a host is reachable from the internet, i.e.
    whether the perimeter FW lets traffic to it pass under the host's
    internet service profile.

    Args:
        profile (HostServiceProfile): Internet service profile of the host.
        port (str): Port of the location, e.g. '443', 'general' or 'package'.
        proto (str): Protocol of the location, e.g. 'tcp'.

    Returns:
        bool: Returns True if the location is exposed to the internet.
    """
    location = (port, proto.lower())
    match profile:
        case HostServiceProfile.HTTP:
            return location in HTTP_LOCATIONS

        case HostServiceProfile.SSH:
            return location in SSH_LOCATIONS

        case HostServiceProfile.HTTP_SSH:
            return location in HTTP_LOCATIONS | SSH_LOCATIONS

        case HostServiceProfile.MULTIPURPOSE:
            return location not in PERIMETER_BLOCKED_LOCATIONS

        case HostServiceProfile.EMPTY:
            return False

        case _:
            logger.error("Invalid service profile: %s", profile.value)
            return False
