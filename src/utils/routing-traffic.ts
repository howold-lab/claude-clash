type Route = 'direct' | 'relay' | 'residential' | 'blocked' | 'other'

export function summarizeRoutingTraffic(connections: IConnectionsItem[]) {
  const totals: Record<Route, { count: number; bytes: number }> = {
    direct: { count: 0, bytes: 0 },
    relay: { count: 0, bytes: 0 },
    residential: { count: 0, bytes: 0 },
    blocked: { count: 0, bytes: 0 },
    other: { count: 0, bytes: 0 },
  }
  const googleLogin = { count: 0, bytes: 0 }
  const residential: IConnectionsItem[] = []
  for (const connection of connections) {
    const { chains } = connection
    // The residential dialer also appears as a separate physical connection.
    if (
      chains.some((name) => /^AI Residential Front \d+$/.test(name)) &&
      !chains.includes('AI Residential Claude')
    )
      continue
    const route: Route = chains.some(
      (name) => name === 'REJECT' || name === 'REJECT-DROP',
    )
      ? 'blocked'
      : chains.includes('DIRECT')
        ? 'direct'
        : chains.some(
              (name) =>
                name === 'AI Residential Claude' ||
                name === 'AI Residential Egress',
            )
          ? 'residential'
          : chains.includes('TS Clash Relay')
            ? 'relay'
            : 'other'
    totals[route].count += 1
    totals[route].bytes += connection.upload + connection.download
    if (route === 'residential') {
      residential.push(connection)
      const host = connection.metadata.host.trim().replace(/\.$/, '').toLowerCase()
      if (host === 'accounts.google.com' || host === 'oauth2.googleapis.com') {
        googleLogin.count += 1
        googleLogin.bytes += connection.upload + connection.download
      }
    }
  }
  residential.sort((a, b) => b.upload + b.download - a.upload - a.download)
  return { totals, residential, googleLogin }
}
