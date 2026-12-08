import SwiftUI

/// **Break-in Attempts** — the list, and what the list adds up to.
///
/// The rows are the same rows. What sits above them now is the reading a list only gives up
/// by being counted: how many at each severity, how many of them something is already
/// stopping, and which kinds of attack make up most of it. Each part of that reading narrows
/// the rows under it when tapped, so "show me the three Highs that are not blocked" is two
/// taps rather than a scroll with a finger on the screen.
struct ThreatsView: View {
    @Environment(AppModel.self) private var model
    @State private var severityFilter: ThreatSeverity?
    @State private var typeFilter: String?
    @State private var handling = Handling.all
    @State private var query = ""
    @State private var confirmClear = false
    @AppStorage("breakdown.threats.expanded") private var breakdownExpanded = true

    /// Whether anything is stopping the address a threat names — the other half of the
    /// question severity asks.
    enum Handling: String, CaseIterable, Identifiable {
        case all = "Everything"
        case open = "Not blocked"
        case blocked = "Blocked"
        var id: String { rawValue }
    }

    private var all: [ThreatInfo] { model.state?.threats ?? [] }

    private func severity(_ t: ThreatInfo) -> ThreatSeverity {
        ThreatSeverity.from(level: t.level, levelNum: t.levelNum)
    }

    /// Sources the server already has a block rule for. The firewall rules carry the
    /// authoritative list; the hosts table is folded in because a threat can name an
    /// address that has since stopped talking and dropped out of the rule listing's view.
    private var blockedIPs: Set<String> {
        var set = (model.state?.firewallRules ?? []).blockedIPs()
        for host in model.state?.hosts ?? [] where host.blocked == true {
            set.insert(host.ip)
        }
        return set
    }

    private func isBlocked(_ t: ThreatInfo, _ blocked: Set<String>) -> Bool {
        t.blockVerdict?.isBlocked ?? blocked.contains(t.sourceIp)
    }

    private func threats(blocked: Set<String>) -> [ThreatInfo] {
        var list = all
        if let severityFilter {
            list = list.filter { severity($0) == severityFilter }
        }
        if let typeFilter {
            list = list.filter { ($0.type ?? "Other") == typeFilter }
        }
        switch handling {
        case .all: break
        // Host-local detections have no address to block, so they are neither: leaving them
        // in "Not blocked" would fill the list you open to find work with rows offering none.
        case .open: list = list.filter { $0.isBlockable && !isBlocked($0, blocked) }
        case .blocked: list = list.filter { $0.isBlockable && isBlocked($0, blocked) }
        }
        if !query.isEmpty {
            let q = query.lowercased()
            list = list.filter {
                $0.title.lowercased().contains(q)
                    || $0.sourceIp.lowercased().contains(q)
                    || ($0.detail?.lowercased().contains(q) ?? false)
                    || ($0.type?.lowercased().contains(q) ?? false)
            }
        }
        return list
    }

    private var isFiltered: Bool {
        severityFilter != nil || typeFilter != nil || handling != .all
    }

    private func clearFilters() {
        severityFilter = nil
        typeFilter = nil
        handling = .all
    }

    var body: some View {
        NavigationStack {
            let blocked = blockedIPs
            let shown = threats(blocked: blocked)
            Group {
                if all.isEmpty {
                    EmptyStateView(
                        icon: "checkmark.shield",
                        title: "All clear",
                        message: "No threat alerts on this server right now."
                    )
                } else {
                    List {
                        breakdown(blocked: blocked)
                            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 10, trailing: 16))
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)

                        if shown.isEmpty {
                            VStack(spacing: 10) {
                                Text(query.isEmpty ? "Nothing matches these filters" : "No matches")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(NSTheme.text)
                                if isFiltered {
                                    Button("Show everything", action: clearFilters)
                                        .buttonStyle(.console(.ghost, compact: true))
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 36)
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                        }

                        ForEach(shown.uniquedRows()) { row in
                            let t = row.value
                            ThreatRow(
                                threat: t,
                                isBlocked: blocked.contains(t.sourceIp),
                                onBlock: { Task { await model.requestBlock(ip: t.sourceIp) } },
                                onUnblock: { Task { await model.unblock(ip: t.sourceIp) } }
                            )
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
            .navigationTitle("Break-in Attempts")
            .navigationBarTitleDisplayMode(.inline)
            .consoleRailToolbar()
            .searchable(text: $query, prompt: "IP, title, type")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Picker("Show", selection: $handling) {
                            ForEach(Handling.allCases) { Text($0.rawValue).tag($0) }
                        }
                        if isFiltered {
                            Button("Show Everything", systemImage: "xmark.circle", action: clearFilters)
                        }
                        Divider()
                        // Clear empties the server's list for every front-end, so it sits
                        // behind a menu and a confirmation rather than one stray tap from the
                        // corner of the screen.
                        Button("Clear All Alerts…", systemImage: "trash", role: .destructive) {
                            confirmClear = true
                        }
                        .disabled(all.isEmpty)
                    } label: {
                        Image(systemName: isFiltered
                              ? "line.3.horizontal.decrease.circle.fill"
                              : "line.3.horizontal.decrease.circle")
                    }
                    .accessibilityLabel("Filter and manage alerts")
                }
            }
            .confirmationDialog(
                "Clear every alert?",
                isPresented: $confirmClear,
                titleVisibility: .visible
            ) {
                Button("Clear \(all.count) alert\(all.count == 1 ? "" : "s")", role: .destructive) {
                    clearFilters()
                    Task { await model.clearThreats() }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Empties this list on the server, for every device. Firewall blocks already written stay in force.")
            }
            .refreshable { await model.refresh(silent: false) }
        }
    }

    // MARK: - The reading

    @ViewBuilder
    private func breakdown(blocked: Set<String>) -> some View {
        let openCount = all.count { $0.isBlockable && !isBlocked($0, blocked) }
        let blockedCount = all.count { $0.isBlockable && isBlocked($0, blocked) }
        VStack(alignment: .leading, spacing: 8) {
            ConsoleBreakdownCard(
                title: "\(all.count) alert\(all.count == 1 ? "" : "s")",
                subtitle: handlingSummary(open: openCount, blocked: blockedCount),
                expanded: $breakdownExpanded
            ) {
                ConsoleShareBar(
                    items: [ThreatSeverity.critical, .high, .medium, .low].map { level in
                        BreakdownItem(
                            id: level.label,
                            label: level.label,
                            count: all.count { severity($0) == level },
                            tint: level.color
                        )
                    },
                    selected: severityFilter?.label,
                    onSelect: { id in
                        let level = [ThreatSeverity.critical, .high, .medium, .low].first { $0.label == id }
                        severityFilter = (severityFilter == level) ? nil : level
                    }
                )

                let types = all.breakdown(top: 5, tint: NSTheme.accent) { $0.type ?? "Other" }
                if types.count > 1 {
                    Divider().overlay(NSTheme.border)
                    Text("By kind")
                        .font(.system(size: 10, weight: .semibold))
                        .textCase(.uppercase)
                        .tracking(0.8)
                        .foregroundStyle(NSTheme.dim)
                    ConsoleRankedBars(
                        items: types,
                        selected: typeFilter,
                        onSelect: { id in typeFilter = (typeFilter == id) ? nil : id }
                    )
                }
            }

            if isFiltered {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        if let severityFilter {
                            ConsoleActiveFilter(text: severityFilter.label, tint: severityFilter.color) {
                                self.severityFilter = nil
                            }
                        }
                        if let typeFilter {
                            ConsoleActiveFilter(text: typeFilter) { self.typeFilter = nil }
                        }
                        if handling != .all {
                            ConsoleActiveFilter(
                                text: handling.rawValue,
                                tint: handling == .blocked ? NSTheme.success : NSTheme.danger
                            ) { handling = .all }
                        }
                    }
                }
            }
        }
    }

    /// "3 not blocked · 5 blocked" — in that order, because the first number is the work.
    private func handlingSummary(open: Int, blocked: Int) -> String {
        var parts: [String] = []
        if open > 0 { parts.append("\(open) not blocked") }
        if blocked > 0 { parts.append("\(blocked) blocked") }
        let local = all.count - open - blocked
        if local > 0 { parts.append("\(local) on this host") }
        return parts.joined(separator: " · ")
    }
}

struct ThreatRow: View {
    let threat: ThreatInfo
    /// Fallback for servers older than 0.6.3, which report no verdict: whether the client
    /// can see a block rule for this source itself. `threat.blockVerdict` outranks it
    /// wherever the server does answer — it knows about dry run and failed blocks, which
    /// no amount of reading the rule list can tell apart from "not blocked".
    var isBlocked: Bool = false
    var onBlock: () -> Void
    var onUnblock: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                SeverityBadge(level: threat.level, levelNum: threat.levelNum)
                if let type = threat.type {
                    // The 0.4 suite reports seven new types; without an icon per kind a
                    // scrolled list reads as one undifferentiated wall of alerts.
                    Label(type, systemImage: threat.icon)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(NSTheme.muted)
                        .lineLimit(1)
                }
                Spacer()
                Text(threat.time)
                    .font(.caption.monospaced())
                    .foregroundStyle(NSTheme.muted)
            }

            Text(threat.title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(NSTheme.text)

            if let detail = threat.detail, !detail.isEmpty {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(NSTheme.muted)
                    .lineLimit(3)
            }

            // Web 0.6.3+: whether this address is actually being blocked. The badge says
            // what, the server's own sentence says why — the gate that stopped it, or the
            // rule already in force. Without it the row names an address and leaves the
            // reader to go and find out whether anything was done about it.
            if let verdict = threat.blockVerdict {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    BlockBadge(verdict: verdict)
                    if let status = threat.blockStatus, !status.isEmpty {
                        Text(status)
                            .font(.caption2)
                            .foregroundStyle(NSTheme.muted)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
            }

            HStack {
                if threat.isBlockable {
                    Label(threat.sourceIp, systemImage: "globe")
                        .font(.caption.monospaced())
                        .foregroundStyle(NSTheme.cyan)
                }
                if let origin = threat.origin, !origin.isEmpty {
                    Text(threat.isBlockable ? "· \(origin)" : origin)
                        .font(.caption)
                        .foregroundStyle(NSTheme.muted)
                        .lineLimit(1)
                }
                Spacer()
                // Host-local detections (new listener, launch item) have no peer to
                // firewall — the server rejects loopback, so the button is only an error.
                if threat.isBlockable {
                    // An address already being dropped offers the release instead, as the
                    // Remote Computers does: re-blocking would only rewrite a rule in force.
                    if threat.blockVerdict?.isBlocked ?? isBlocked {
                        Button("Unblock", action: onUnblock)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(NSTheme.success)
                    } else {
                        Button("Block", action: onBlock)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(NSTheme.danger)
                    }
                }
            }
        }
        .padding(.vertical, 6)
    }
}
