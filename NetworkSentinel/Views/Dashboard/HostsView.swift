import SwiftUI
import UIKit

/// **Remote Computers** — every machine this one has talked to.
///
/// Over the rows: how many of them are blocked, how many the server has flagged and nothing
/// is stopping, and where in the world most of them are. Each is a filter on the list below.
struct HostsView: View {
    @Environment(AppModel.self) private var model
    /// Set when this list is one half of the Traffic tab; nil when it stands alone.
    var mode: Binding<TrafficMode>?
    @State private var query = ""
    @State private var standing: Standing?
    @State private var placeFilter: String?
    @State private var confirmBlock: HostInfo?
    @State private var confirmUnblock: HostInfo?
    @AppStorage("hosts.sort") private var sort = Sort.active
    @AppStorage("breakdown.hosts.expanded") private var breakdownExpanded = true

    /// Where a machine stands with the firewall. Three buckets that add up to every host.
    enum Standing: String, CaseIterable {
        case flagged = "Flagged"
        case blocked = "Blocked"
        case clean = "Clean"

        var tint: Color {
            switch self {
            case .flagged: return NSTheme.warning
            case .blocked: return NSTheme.danger
            case .clean: return NSTheme.signal
            }
        }

        static func of(_ h: HostInfo) -> Standing {
            if h.blocked == true { return .blocked }
            return ThreatSeverity.from(level: h.threat, levelNum: h.threatLevel) > .none ? .flagged : .clean
        }
    }

    enum Sort: String, CaseIterable {
        case active = "Most Active Now"
        case total = "Most Connections Overall"
        case threat = "Highest Threat"
        case name = "Name"
    }

    private var all: [HostInfo] { model.state?.hosts ?? [] }

    private var hosts: [HostInfo] {
        var list = all
        if let standing {
            list = list.filter { Standing.of($0) == standing }
        }
        if let placeFilter {
            list = list.filter { (GeoPlace.of($0.geo) ?? "Unknown") == placeFilter }
        }
        if !query.isEmpty {
            let q = query.lowercased()
            list = list.filter {
                $0.ip.lowercased().contains(q)
                    || ($0.name?.lowercased().contains(q) ?? false)
                    || ($0.hostName?.lowercased().contains(q) ?? false)
                    || ($0.geo?.lowercased().contains(q) ?? false)
                    || ($0.threat?.lowercased().contains(q) ?? false)
            }
        }
        switch sort {
        case .active:
            return list.sorted { ($0.active ?? 0) > ($1.active ?? 0) }
        case .total:
            return list.sorted { ($0.total ?? 0) > ($1.total ?? 0) }
        case .threat:
            return list.sorted {
                let l = ThreatSeverity.from(level: $0.threat, levelNum: $0.threatLevel)
                let r = ThreatSeverity.from(level: $1.threat, levelNum: $1.threatLevel)
                return l != r ? l > r : ($0.active ?? 0) > ($1.active ?? 0)
            }
        case .name:
            return list.sorted {
                ($0.name ?? $0.ip).localizedStandardCompare($1.name ?? $1.ip) == .orderedAscending
            }
        }
    }

    private var isFiltered: Bool { standing != nil || placeFilter != nil }

    @ViewBuilder
    private var breakdown: some View {
        let flagged = all.count { Standing.of($0) == .flagged }
        VStack(alignment: .leading, spacing: 8) {
            ConsoleBreakdownCard(
                title: "\(all.count) computer\(all.count == 1 ? "" : "s")",
                subtitle: flagged > 0
                    ? "\(flagged) flagged and not blocked"
                    : "Nothing flagged that is not already blocked",
                expanded: $breakdownExpanded
            ) {
                ConsoleShareBar(
                    items: Standing.allCases.map { s in
                        BreakdownItem(
                            id: s.rawValue,
                            label: s.rawValue,
                            count: all.count { Standing.of($0) == s },
                            tint: s.tint
                        )
                    },
                    selected: standing?.rawValue,
                    onSelect: { id in
                        let picked = Standing(rawValue: id)
                        standing = (standing == picked) ? nil : picked
                    }
                )

                let places = all.breakdown(top: 5, tint: NSTheme.signal) { GeoPlace.of($0.geo) ?? "Unknown" }
                if places.count > 1 {
                    Divider().overlay(NSTheme.border)
                    Text("By location")
                        .font(.system(size: 10, weight: .semibold))
                        .textCase(.uppercase)
                        .tracking(0.8)
                        .foregroundStyle(NSTheme.dim)
                    ConsoleRankedBars(
                        items: places,
                        selected: placeFilter,
                        onSelect: { id in placeFilter = (placeFilter == id) ? nil : id }
                    )
                }
            }

            if isFiltered {
                HStack(spacing: 6) {
                    if let standing {
                        ConsoleActiveFilter(text: standing.rawValue, tint: standing.tint) {
                            self.standing = nil
                        }
                    }
                    if let placeFilter {
                        ConsoleActiveFilter(text: placeFilter, tint: NSTheme.signal) {
                            self.placeFilter = nil
                        }
                    }
                }
            }
        }
    }

    var body: some View {
        NavigationStack {
            let shown = hosts
            Group {
                if all.isEmpty {
                    EmptyStateView(
                        icon: "network.slash",
                        title: "No hosts",
                        message: "Remote peers will appear here as traffic is observed."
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

                        ForEach(shown) { h in
                            HostRow(host: h)
                                .listRowBackground(NSTheme.row)
                                .listRowSeparatorTint(NSTheme.border)
                                .swipeActions(edge: .trailing) {
                                    if h.blocked == true {
                                        Button {
                                            confirmUnblock = h
                                        } label: {
                                            Label("Unblock", systemImage: "lock.open")
                                        }
                                        .tint(NSTheme.success)
                                    } else {
                                        Button(role: .destructive) {
                                            confirmBlock = h
                                        } label: {
                                            Label("Block", systemImage: "hand.raised.fill")
                                        }
                                    }
                                }
                                .contextMenu {
                                    if h.blocked == true {
                                        Button("Unblock \(h.ip)") {
                                            Task { await model.unblock(ip: h.ip) }
                                        }
                                    } else {
                                        Button("Block \(h.ip)", role: .destructive) {
                                            Task { await model.requestBlock(ip: h.ip) }
                                        }
                                    }
                                    Button("Copy IP") {
                                        UIPasteboard.general.string = h.ip
                                    }
                                }
                        }
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                }
            }
            .nsSleepAware(model.isAsleep) { Task { await model.wakeConsole() } }
            .background { AmbientField() }
            .navigationTitle("Remote Computers")
            .consoleRailToolbar()
            .navigationBarTitleDisplayMode(mode == nil ? .automatic : .inline)
            .searchable(text: $query, prompt: "IP, name, geo")
            .toolbar {
                if let mode {
                    ToolbarItem(placement: .principal) {
                        TrafficModePicker(mode: mode)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Picker("Sort by", selection: $sort) {
                            ForEach(Sort.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                        if isFiltered {
                            Divider()
                            Button("Show Everything", systemImage: "xmark.circle") {
                                standing = nil
                                placeFilter = nil
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.up.arrow.down.circle")
                    }
                    .accessibilityLabel("Sort computers")
                }
            }
            .refreshable { await model.refresh(silent: false) }
            .confirmationDialog("Block this IP?", isPresented: Binding(
                get: { confirmBlock != nil },
                set: { if !$0 { confirmBlock = nil } }
            ), titleVisibility: .visible) {
                if let h = confirmBlock {
                    Button("Block \(h.ip)", role: .destructive) {
                        Task { await model.requestBlock(ip: h.ip) }
                        confirmBlock = nil
                    }
                    Button("Cancel", role: .cancel) { confirmBlock = nil }
                }
            } message: {
                Text("Creates a Network Sentinel firewall rule on the remote host.")
            }
            .confirmationDialog("Unblock this IP?", isPresented: Binding(
                get: { confirmUnblock != nil },
                set: { if !$0 { confirmUnblock = nil } }
            ), titleVisibility: .visible) {
                if let h = confirmUnblock {
                    Button("Unblock \(h.ip)") {
                        Task { await model.unblock(ip: h.ip) }
                        confirmUnblock = nil
                    }
                    Button("Cancel", role: .cancel) { confirmUnblock = nil }
                }
            }
        }
    }
}

struct HostRow: View {
    let host: HostInfo

    private var severity: ThreatSeverity {
        ThreatSeverity.from(level: host.threat, levelNum: host.threatLevel)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(host.name ?? host.ip)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(NSTheme.text)
                    .lineLimit(1)
                Spacer()
                if host.blocked == true {
                    Text("BLOCKED")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(NSTheme.danger)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(NSTheme.danger.opacity(0.15), in: Capsule())
                }
            }

            HStack(spacing: 8) {
                Text(host.ip)
                    .font(.caption.monospaced())
                    .foregroundStyle(NSTheme.cyan)
                if let geo = host.geo, !geo.isEmpty {
                    Text("· \(geo)")
                        .font(.caption)
                        .foregroundStyle(NSTheme.muted)
                        .lineLimit(1)
                }
            }

            HStack(spacing: 14) {
                metric(icon: "bolt.fill", text: "\(host.active ?? 0) active")
                metric(icon: "sum", text: "\(host.total ?? 0) total")
                metric(icon: "door.left.hand.open", text: "\(host.ports ?? 0) ports")
                Spacer()
                if let threat = host.threat, !threat.isEmpty, severity > .none {
                    Text(threat)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(severity.color)
                }
            }

            if let last = host.lastSeen {
                Text("Last seen \(last)")
                    .font(.caption2)
                    .foregroundStyle(NSTheme.muted)
            }
        }
        .padding(.vertical, 6)
    }

    private func metric(icon: String, text: String) -> some View {
        Label(text, systemImage: icon)
            .font(.caption2)
            .foregroundStyle(NSTheme.muted)
            .labelStyle(.titleAndIcon)
    }
}
