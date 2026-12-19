export default function setup({ cidr, dns, inbound, outbound, reject }) {
    const resolver = dns.system()
    const direct = outbound.direct({ resolver })
    const loopback = cidr(["127.0.0.0/8", "::1/128"])
    const corporate = cidr("10.0.0.0/8")
    const gateway = outbound.gateway({
        host: "gateway.example.org",
        token: "replace-with-your-token",
        transport: "auto",
        resolver,
    })

    inbound.tun({ resolver, trySetupDNS: true, mtu: 1500, fakeIp: { ttl: 60 } })
    inbound.http("127.0.0.1:8080")
    inbound.socks5("127.0.0.1:1080")

    async function route(host) {
        if (host === "blocked.example") return reject
        if (host === "localhost" || loopback.contains(host)) return direct

        if (host.endsWith(".corp.example")) {
            const ips = await resolver.lookup(host)
            if (ips.some(ip => corporate.contains(ip))) return direct
        }
        return gateway
    }

    return { route, tryMonitorNetworkChange: true }
}
