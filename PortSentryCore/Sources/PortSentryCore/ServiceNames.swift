import Foundation

/// Maps well-known ports to a service name (Module 5).
/// A pragmatic common set; can be expanded to the full IANA registry later.
public enum ServiceNames {

    /// Returns the service name for a port, or nil if unknown.
    public static func name(for port: Int) -> String? {
        table[port]
    }

    public static let table: [Int: String] = [
        20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        37: "Time", 43: "WHOIS", 49: "TACACS", 53: "DNS", 67: "DHCP",
        68: "DHCP", 69: "TFTP", 79: "Finger", 80: "HTTP", 88: "Kerberos",
        102: "MS Exchange", 110: "POP3", 111: "RPC", 113: "Ident",
        119: "NNTP", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
        139: "SMB", 143: "IMAP", 161: "SNMP", 162: "SNMP Trap", 179: "BGP",
        194: "IRC", 201: "AppleTalk", 389: "LDAP", 427: "SLP", 443: "HTTPS",
        445: "SMB", 464: "Kerberos", 465: "SMTPS", 500: "IKE/IPsec",
        514: "Syslog", 515: "LPD", 520: "RIP", 523: "IBM DB2", 540: "UUCP",
        548: "AFP", 554: "RTSP", 587: "SMTP Submission", 623: "IPMI",
        631: "IPP", 636: "LDAPS", 873: "Rsync", 902: "VMware", 989: "FTPS",
        990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
        1194: "OpenVPN", 1433: "SQL Server", 1434: "SQL Server",
        1521: "Oracle", 1701: "L2TP", 1723: "PPTP", 1812: "RADIUS",
        1813: "RADIUS", 1883: "MQTT", 2049: "NFS", 2082: "cPanel",
        2083: "cPanel SSL", 2222: "SSH Alt", 2375: "Docker", 2376: "Docker TLS",
        2483: "Oracle", 2484: "Oracle SSL", 3000: "Dev/Node", 3128: "Squid",
        3268: "LDAP GC", 3283: "Apple Remote Desktop", 3306: "MySQL",
        3389: "RDP", 3690: "SVN", 4444: "Metasploit", 4500: "IPsec NAT-T",
        5000: "UPnP", 5001: "Sync", 5060: "SIP", 5061: "SIP TLS",
        5222: "XMPP", 5353: "mDNS", 5432: "PostgreSQL", 5555: "ADB",
        5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5938: "TeamViewer",
        6379: "Redis", 6443: "Kubernetes API", 6667: "IRC", 7000: "AirPlay",
        8000: "HTTP Alt", 8080: "HTTP Alt", 8086: "InfluxDB", 8443: "HTTPS Alt",
        8888: "HTTP Alt", 9000: "SonarQube", 9090: "Prometheus",
        9200: "Elasticsearch", 9300: "Elasticsearch", 9418: "Git",
        11211: "Memcached", 27017: "MongoDB", 25565: "Minecraft",
        32400: "Plex", 51820: "WireGuard"
    ]
}
