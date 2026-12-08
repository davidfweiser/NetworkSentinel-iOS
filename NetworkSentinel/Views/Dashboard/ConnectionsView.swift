import SwiftUI

/// **Live Connections** — every open socket, under a count of what they add up to.
///
/// The card at the top answers the question a flat list of sockets cannot: what is most of
/// this? By program, by where the far end is, by protocol or by state — whichever the menu in
/// its corner is set to — and tapping a bar narrows the rows to that one thing.
struct ConnectionsView: View {
    @Environment(AppModel.self) private var model
    /// Set when this list is one half of the Traffic tab; nil when it stands alone.
    var mode: Binding<TrafficMode>?
    @State private var query = ""
    @State private var filter: String?
    @AppStorage("breakdown.connections.by") private var dimension = Dimension.process
    @AppStorage("breakdown.connections.expanded") private var breakdownExpanded = true

    enum Dimension: String, CaseIterable {
        case process = "Program"
        case place = "Location"
        case protocolName = "Protocol"
        case state = "State"

        func key(_ c: ConnectionInfo) -> String? {
            switch self {
            case .process: return c.process ?? "unknown"
            case .place: return GeoPlace.of(c.geo) ?? "Unknown"
            case .protocolName: return c.protocolName.uppercased()
            case .state: return c.state ?? "—"
            }
        }

        var tint: Color {
            switch self {
            case .process: return NSTheme.accent
            case .place: return NSTheme.signal
            case .protocolName: return NSTheme.cyan
            case .state: return NSTheme.success
            }
        }
    }

    private var all: [ConnectionInfo] { model.state?.connections ?? [] }

    private var connections: [ConnectionInfo] {
        var list = all
        if let filter {
            list = list.filter { dimension.key($0) == filter }
        }
        if !query.isEmpty {
            let q = query.lowercased()
            list = list.filter {
                $0.local.lowercased().contains(q)
                    || $0.remote.lowercased().contains(q)
                    || ($0.process?.lowercased().contains(q) ?? false)
                    || ($0.state?.lowercased().contains(q) ?? false)
                    || ($0.geo?.lowercased().contains(q) ?? false)
                    || $0.protocolName.lowercased().contains(q)
            }
        }
        return list
    }

    var body: some View {
        NavigationStack {
            let shown = connections
            Group {
                if all.isEmpty {
                    EmptyStateView(
                        icon: "arrow.left.arrow.right",
                        title: "No connections",
                        message: "Active TCP/UDP sessions will show up here."
                    )
                } else {
                    List {
                        breakdown
                            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 10, trailing: 16))
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)

                        if shown.isEmpty {
                            Text("No matches")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(NSTheme.muted)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 36)
                                .listRowBackground(Color.clear)
                                .listRowSeparator(.hidden)
                        }

                        ForEach(shown.uniquedRows()) { row in
                            let c = row.value
                            ConnectionRow(connection: c) {
                                if let ip = c.remoteAddress, !ip.isEmpty {
                                    Task { await model.requestBlock(ip: ip) }
                                }
                            }
                            .listRowBackground(NSTheme.row)
                            .listRowSeparatorTint(NSTheme.border)
                        }
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                }
            }
            .nsSleepAware(model.isAsleep) { Task { await model.wakeConsole() } }
            .background { AmbientField() }
            .navigationTitle("Live Connections")
            .consoleRailToolbar()
            .navigationBarTitleDisplayMode(mode == nil ? .automatic : .inline)
            .searchable(text: $query, prompt: "Process, IP, state")
            .toolbar {
                if let mode {
                    ToolbarItem(placement: .principal) {
                        TrafficModePicker(mode: mode)
                    }
                }
            }
            .refreshable { await model.refresh(silent: false) }
            // A filter names a value of one dimension; under another it would match nothing.
            .onChange(of: dimension) { _, _ in filter = nil }
        }
    }

    @ViewBuilder
    private var breakdown: some View {
        let items = all.breakdown(top: 6, tint: dimension.tint, by: dimension.key)
        let programs = Set(all.map { $0.process ?? "unknown" }).count
        VStack(alignment: .leading, spacing: 8) {
            ConsoleBreakdownCard(
                title: "\(all.count) connection\(all.count == 1 ? "" : "s")",
                subtitle: "\(programs) program\(programs == 1 ? "" : "s") talking",
                expanded: $breakdownExpanded
            ) {
                ConsoleDimensionMenu(
                    options: Dimension.allCases,
                    selection: $dimension,
                    label: { $0.rawValue }
                )
            } content: {
                ConsoleRankedBars(
                    items: items,
                    selected: filter,
                    onSelect: { id in filter = (filter == id) ? nil : id }
                )
            }

            if let filter {
                ConsoleActiveFilter(
                    text: "\(dimension.rawValue): \(filter) · \(connections.count)",
                    tint: dimension.tint
                ) { self.filter = nil }
            }
        }
    }
}

struct ConnectionRow: View {
    let connection: ConnectionInfo
    var onBlock: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(connection.protocolName.uppercased())
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(NSTheme.accent)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(NSTheme.accentSoft, in: RoundedRectangle(cornerRadius: 4))

                Text(connection.process ?? "unknown")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(NSTheme.text)
                    .lineLimit(1)

                if let pid = connection.pid {
                    Text("pid \(pid)")
                        .font(.caption2)
                        .foregroundStyle(NSTheme.muted)
                }

                Spacer()

                if let state = connection.state {
                    Text(state)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(stateColor(state))
                }
            }

            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Local")
                        .font(.caption2)
                        .foregroundStyle(NSTheme.muted)
                    Text(connection.local)
                        .font(.caption.monospaced())
                        .foregroundStyle(NSTheme.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                }
                Spacer(minLength: 8)
                Image(systemName: "arrow.right")
                    .font(.caption2)
                    .foregroundStyle(NSTheme.muted)
                    .padding(.top, 14)
                Spacer(minLength: 8)
                VStack(alignment: .trailing, spacing: 2) {
                    Text("Remote")
                        .font(.caption2)
                        .foregroundStyle(NSTheme.muted)
                    Text(connection.remote)
                        .font(.caption.monospaced())
                        .foregroundStyle(NSTheme.cyan)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                }
            }

            HStack {
                if let geo = connection.geo, !geo.isEmpty {
                    Text(geo)
                        .font(.caption2)
                        .foregroundStyle(NSTheme.muted)
                        .lineLimit(1)
                }
                Spacer()
                if let last = connection.lastSeen {
                    Text(last)
                        .font(.caption2.monospaced())
                        .foregroundStyle(NSTheme.muted)
                }
                if let ip = connection.remoteAddress, IPScope.of(ip).isBlockable {
                    Button("Block", action: onBlock)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(NSTheme.danger)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func stateColor(_ state: String) -> Color {
        switch state.uppercased() {
        case "ESTABLISHED": return NSTheme.success
        case "LISTEN": return NSTheme.accent
        case "TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2": return NSTheme.warning
        default: return NSTheme.muted
        }
    }
}
