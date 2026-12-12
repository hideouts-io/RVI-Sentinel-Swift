import AppKit
import SwiftUI

struct AnalysisView: View {
    @EnvironmentObject private var appState: AppState
    @State private var selectedResultTab = ResultTab.summary

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            if appState.analysisResult != nil {
                ScrollView { captureControls }
                    .frame(maxHeight: 200)
            } else {
                captureControls
            }
            if let result = appState.analysisResult {
                ScrollView(.horizontal) {
                    Picker("Result", selection: $selectedResultTab) {
                        ForEach(ResultTab.allCases) { tab in Text(tab.rawValue).tag(tab) }
                    }
                    .pickerStyle(.segmented)
                    .fixedSize(horizontal: true, vertical: false)
                    .accessibilityIdentifier(AccessibilityIdentifier.analysisResultPicker.rawValue)
                }
                resultView(result: result).id(appState.selectedAnalysisID)
                    .frame(minHeight: 300, maxHeight: .infinity)
            } else {
                ContentUnavailableView("No analysis results", systemImage: "doc.text.magnifyingglass", description: Text("Choose an authorized capture. Analysis uses recorded metadata and captured hostname evidence. Current reverse DNS is a separate action."))
            }
        }
        .padding(28)
        .navigationTitle("Analysis")
    }

    private var captureControls: some View {
        VStack(alignment: .leading, spacing: 18) {
            PageHeader(title: "Analysis", subtitle: "Local packet decoding with explicit evidence provenance and coverage", symbol: "waveform.path.ecg.rectangle")
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Authorized capture").font(.caption).foregroundStyle(.secondary)
                    Text(appState.analysisCaptureURL?.path ?? "No capture selected")
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Button("Choose Capture…") { appState.chooseAnalysisCapture() }
                    .disabled(appState.isAnalyzing)
                    .accessibilityHint(appState.isAnalyzing
                        ? "A local analysis is already running."
                        : "Chooses one or more authorized PCAP, PCAPNG, or CAP files and replaces the current queue. Analysis starts only when requested.")
                    .accessibilityIdentifier(AccessibilityIdentifier.chooseAnalysisCapture.rawValue)
                if appState.isAnalyzing {
                    Button("Cancel Queue", role: .destructive) { Task { await appState.cancelAnalysis() } }
                        .accessibilityHint("Stops the active analysis and cancels all pending captures. Completed results remain available.")
                        .accessibilityIdentifier(AccessibilityIdentifier.cancelAnalysis.rawValue)
                }
                Button(analysisActionTitle) { Task { await appState.startAnalysis() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(appState.analysisCaptureURL == nil || appState.isAnalyzing)
                    .accessibilityHint(startAnalysisHint)
                    .accessibilityIdentifier(AccessibilityIdentifier.startAnalysis.rawValue)
            }
            if !appState.analysisQueue.isEmpty {
                captureQueue
            }
            if appState.importedCaptureSource != .liveDeviceRVI {
                Picker(appState.analysisQueue.count > 1 ? "Import origin for queued captures" : "Import origin", selection: $appState.importedCaptureSource) {
                    Text("Unknown origin").tag(PacketSourceProvenance.unknown)
                    Text("I identify this as device RVI").tag(PacketSourceProvenance.userDeclaredRVI)
                }.disabled(appState.isAnalyzing || appState.analysisResult != nil)
                    .accessibilityIdentifier("analysis.capture.origin")
            }
            if let integrity = appState.analysisIntegrity {
                Text(integrityLabel(integrity)).font(.caption).foregroundStyle(.secondary)
                    .accessibilityIdentifier("analysis.capture.integrity")
            }
            AnalysisProgressView(progress: appState.analysisProgress, isAnalyzing: appState.isAnalyzing)
        }
    }

    private var captureQueue: some View {
        // Keep identifiers on rows/actions: identifying this GroupBox breaks macOS 27 automation traversal.
        GroupBox("Capture queue (\(appState.analysisQueue.count.formatted()))") {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(appState.analysisQueue) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                if item.status == .analyzing { ProgressView().controlSize(.small) }
                                Text(item.captureURL.lastPathComponent).font(.headline).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(item.status.rawValue)
                                    .accessibilityIdentifier("analysis.queue.status.\(item.id.uuidString)")
                                if item.result != nil {
                                    Button(appState.selectedAnalysisID == item.id ? "Viewing Results" : "View Results") {
                                        appState.selectAnalysisResult(id: item.id)
                                    }
                                    .disabled(appState.selectedAnalysisID == item.id)
                                    .accessibilityIdentifier("analysis.queue.select.\(item.id.uuidString)")
                                }
                            }
                            Text(item.captureURL.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            Text(item.error ?? item.progress.status)
                                .font(.caption)
                                .foregroundStyle(item.error == nil ? Color.secondary : Color.red)
                                .textSelection(.enabled)
                                .accessibilityIdentifier("analysis.queue.progress.\(item.id.uuidString)")
                            if item.progress.decodedPackets > 0 {
                                Text("\(item.progress.decodedPackets.formatted()) packets").font(.caption.monospacedDigit())
                            }
                        }
                        .accessibilityElement(children: .contain)
                        .accessibilityIdentifier("analysis.queue.capture.\(item.id.uuidString)")
                    }
                }
                .padding(6)
            }
            .frame(maxHeight: appState.analysisQueue.count == 1 ? 110 : 220)
        }
    }

    private var analysisActionTitle: String {
        if appState.analysisQueue.contains(where: { $0.status == .queued }) {
            return appState.analysisQueue.count > 1 ? "Analyze Queue" : "Analyze Locally"
        }
        if appState.analysisQueue.contains(where: { $0.status == .failed || $0.status == .cancelled }) {
            return "Retry Incomplete"
        }
        return appState.analysisQueue.count > 1 ? "Reanalyze Selected" : "Analyze Locally"
    }

    private var startAnalysisHint: String {
        if appState.isAnalyzing {
            return "A local analysis is already running."
        }
        if appState.analysisCaptureURL == nil {
            return "Choose an authorized packet capture before analyzing."
        }
        if appState.analysisQueue.contains(where: { $0.status == .failed || $0.status == .cancelled }) {
            return "Retries failed and cancelled captures in order, retaining completed results. No active hostname lookups are performed."
        }
        return "Decodes queued captures in order, or reanalyzes the selected completed capture, without active hostname lookups."
    }

    @ViewBuilder
    private func resultView(result: NativeAnalysisResult) -> some View {
        switch selectedResultTab {
        case .summary: AnalysisSummaryView(result: result)
        case .endpoints: EndpointResultsView(endpoints: result.endpoints, hostnames: result.hostnames)
        case .hostnames: HostnameResultsView(hostnames: result.hostnames)
        case .protocols: ProtocolResultsView(protocols: result.protocols)
        case .details: ProtocolDetailResultsView(details: result.protocolDetails)
        case .ports: PortResultsView(ports: result.ports)
        case .packets:
            if let packets = result.packetAnalysis {
                PacketBrowserView(result: packets, supportedFields: Set(result.coverage.supportedFields), interfaceNames: result.summary.interfaces, names: result.capturedHostnameAssociations ?? [:]).id(packets.artifact.id)
            } else {
                ContentUnavailableView("No retained packets", systemImage: "list.bullet.rectangle", description: Text("Reanalyze this capture to populate its timeline and sessions."))
            }
        case .coverage: CoverageView(coverage: result.coverage)
        }
    }
}

private enum ResultTab: String, CaseIterable, Identifiable {
    case summary = "Summary"
    case packets = "Packets & Sessions"
    case endpoints = "Endpoints"
    case hostnames = "Hostnames"
    case protocols = "Protocols"
    case details = "Protocol Details"
    case ports = "Ports"
    case coverage = "Coverage"

    var id: String { rawValue }
}

struct AnalysisProgressView: View {
    let progress: AnalysisProgress
    let isAnalyzing: Bool

    var body: some View {
        HStack(spacing: 10) {
            if isAnalyzing { ProgressView().controlSize(.small) }
            Text(progress.status).foregroundStyle(.secondary)
            Spacer()
            if progress.decodedPackets > 0 { Text("\(progress.decodedPackets.formatted()) packets").font(.caption.monospacedDigit()) }
        }
        .accessibilityIdentifier(AccessibilityIdentifier.analysisProgress.rawValue)
    }
}

struct AnalysisSummaryView: View {
    let result: NativeAnalysisResult

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 190))], spacing: 12) {
                    metric("Packets", result.summary.packetCount.formatted(), "analysis.summary.packets")
                    metric("Captured bytes", ByteCountFormatter.string(fromByteCount: result.summary.byteCount, countStyle: .file), "analysis.summary.bytes")
                    metric("Endpoints", result.endpoints.count.formatted(), "analysis.summary.endpoints")
                    metric("Hostname evidence", result.hostnames.count.formatted(), "analysis.summary.hostnames")
                    metric("Protocols", result.protocols.count.formatted(), "analysis.summary.protocols")
                    metric("Interfaces in metadata", result.summary.interfaces.isEmpty ? "Not reported" : result.summary.interfaces.joined(separator: ", "), "analysis.summary.interfaces")
                }
                GroupBox("Evidence provenance") {
                    Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 7) {
                        GridRow { Text("Capture").foregroundStyle(.secondary); Text(result.summary.captureURL.path).accessibilityIdentifier("analysis.summary.capture") }
                        GridRow { Text("SHA-256").foregroundStyle(.secondary); Text(result.summary.captureSHA256).font(.caption.monospaced()).accessibilityIdentifier("analysis.summary.sha256") }
                        GridRow { Text("First packet").foregroundStyle(.secondary); Text(result.summary.firstPacket?.formatted() ?? "Unavailable").accessibilityIdentifier("analysis.summary.first-packet") }
                        GridRow { Text("Last packet").foregroundStyle(.secondary); Text(result.summary.lastPacket?.formatted() ?? "Unavailable").accessibilityIdentifier("analysis.summary.last-packet") }
                        GridRow { Text("Decoder").foregroundStyle(.secondary); Text(result.coverage.tsharkVersion).accessibilityIdentifier("analysis.summary.decoder") }
                        GridRow { Text("Active resolution").foregroundStyle(.secondary); Text(result.coverage.activeResolutionEnabled ? "Enabled for IPv4 and IPv6" : "Disabled").accessibilityIdentifier("analysis.summary.active-resolution") }
                    }
                    .textSelection(.enabled)
                    .padding(.vertical, 6)
                }
                LimitationBanner()
            }
        }
    }

    private func metric(_ title: String, _ value: String, _ identifier: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.bold()).lineLimit(2).accessibilityIdentifier(identifier)
        }
        .frame(maxWidth: .infinity, minHeight: 65, alignment: .leading)
        .padding()
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
    }
}

struct EndpointResultsView: View {
    let endpoints: [EndpointObservation]
    let hostnames: [HostnameEvidence]

    var body: some View {
        Table(endpoints) {
            TableColumn("Address") { Text($0.address).font(.body.monospaced()).textSelection(.enabled) }.width(min: 150, ideal: 220)
            TableColumn("Resolved hostname") { endpoint in
                Text(endpointHostnameLabel(address: endpoint.address, hostnames: hostnames))
                    .lineLimit(2)
                    .textSelection(.enabled)
            }
            .width(min: 170, ideal: 250)
            TableColumn("Name source") { endpoint in
                Text(endpointHostnameProvenanceLabel(address: endpoint.address, hostnames: hostnames))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .width(min: 150, ideal: 210)
            TableColumn("Scope") { Text($0.classification) }.width(110)
            TableColumn("Source / destination packets") { Text("\($0.sourcePackets) / \($0.destinationPackets)").monospacedDigit() }.width(170)
            TableColumn("Traffic") { Text(ByteCountFormatter.string(fromByteCount: $0.sourceBytes + $0.destinationBytes, countStyle: .file)) }.width(95)
            TableColumn("Protocols") { Text($0.protocols.map(\.rawValue).joined(separator: ", ")).lineLimit(2) }
            TableColumn("Process") { Text($0.processAttribution.processName).foregroundStyle(.secondary) }.width(min: 180, ideal: 240)
        }
    }
}

func endpointHostnameLabel(address: String, hostnames: [HostnameEvidence]) -> String {
    let names: [String] = Array(Set(hostnames.filter { $0.address == address }.map(\.hostname))).sorted()
    return names.isEmpty ? "Not resolved" : names.joined(separator: ", ")
}

func endpointHostnameProvenanceLabel(address: String, hostnames: [HostnameEvidence]) -> String {
    let sources: [String] = Array(Set(hostnames.filter { $0.address == address }.map { $0.provenance.rawValue })).sorted()
    return sources.isEmpty ? "No hostname evidence" : sources.joined(separator: ", ")
}

struct HostnameResultsView: View {
    let hostnames: [HostnameEvidence]

    var body: some View {
        Table(hostnames) {
            TableColumn("Hostname") { Text($0.hostname).textSelection(.enabled) }.width(min: 180, ideal: 260)
            TableColumn("Related IP") { Text($0.address ?? "Not established").font(.body.monospaced()) }.width(min: 130, ideal: 180)
            TableColumn("Provenance") { Text($0.provenance.rawValue) }.width(min: 150, ideal: 210)
            TableColumn("Confidence") { Text($0.confidence.rawValue) }.width(90)
            TableColumn("First seen") { Text($0.firstSeen.formatted(date: .omitted, time: .standard)) }.width(100)
            TableColumn("Last seen") { Text($0.lastSeen.formatted(date: .omitted, time: .standard)) }.width(100)
        }
    }
}

struct ProtocolResultsView: View {
    let protocols: [ProtocolObservation]

    var body: some View {
        Table(protocols) {
            TableColumn("Protocol") { Text($0.protocolKind.rawValue).font(.headline) }.width(min: 130, ideal: 180)
            TableColumn("Packets") { Text($0.packetCount.formatted()).monospacedDigit() }.width(90)
            TableColumn("Bytes") { Text(ByteCountFormatter.string(fromByteCount: $0.byteCount, countStyle: .file)) }.width(90)
            TableColumn("Identification evidence") { Text($0.identification).foregroundStyle(.secondary) }
        }
    }
}

struct ProtocolDetailResultsView: View {
    let details: [ProtocolDetailObservation]

    var body: some View {
        if details.isEmpty {
            ContentUnavailableView(
                "No supported protocol details were decoded",
                systemImage: "list.bullet.rectangle",
                description: Text("Review Coverage to see which TShark fields are supported. Missing metadata is not proof that an activity did not occur.")
            )
        } else {
            Table(details) {
                TableColumn("Protocol") { Text($0.protocolKind.rawValue).font(.headline) }.width(min: 110, ideal: 150)
                TableColumn("Category") { Text($0.category) }.width(min: 110, ideal: 150)
                TableColumn("Field") { Text($0.label) }.width(min: 130, ideal: 190)
                TableColumn("Observed value") { Text($0.value).font(.body.monospaced()).textSelection(.enabled) }.width(min: 160, ideal: 260)
                TableColumn("Count") { Text($0.occurrenceCount.formatted()).monospacedDigit() }.width(70)
                TableColumn("Evidence source") { Text($0.field.rawValue).font(.caption.monospaced()) }.width(min: 130, ideal: 190)
                TableColumn("Limit") { Text($0.evidenceBoundary).foregroundStyle(.secondary) }.width(min: 220, ideal: 300)
            }
        }
    }
}

struct PortResultsView: View {
    let ports: [PortObservation]

    var body: some View {
        Table(ports) {
            TableColumn("Transport") { Text($0.transport) }.width(80)
            TableColumn("Port") { Text($0.port.formatted()).monospacedDigit() }.width(70)
            TableColumn("Standard service") { Text($0.standardService).font(.headline) }.width(min: 140, ideal: 190)
            TableColumn("Observed packets") { Text($0.packetCount.formatted()).monospacedDigit() }.width(120)
            TableColumn("Usual purpose") { Text($0.explanation) }
            TableColumn("Limit") { Text($0.evidenceBoundary).foregroundStyle(.secondary) }.width(min: 200, ideal: 280)
        }
    }
}

struct CoverageView: View {
    let coverage: AnalysisCoverage

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                GroupBox("Decoder coverage") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(coverage.tsharkVersion).font(.headline)
                        Text("\(coverage.supportedFields.count) requested fields supported; \(coverage.unsupportedFields.count) unsupported by this installation.")
                        Text("Active resolution: \(coverage.activeResolutionEnabled ? "Enabled" : "Disabled")")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 6)
                }
                GroupBox("Unsupported fields") {
                    Text(coverage.unsupportedFields.isEmpty ? "None" : coverage.unsupportedFields.map(\.rawValue).joined(separator: "\n"))
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                GroupBox("Limitations") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(coverage.limitations, id: \.self) { Label($0, systemImage: "info.circle") }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 6)
                }
            }
        }
    }
}

private func integrityLabel(_ state: PacketIntegrityState) -> String {
    switch state {
    case .pending: "SHA-256 verification pending"
    case .verified: "Original capture SHA-256 verified before and after analysis"
    case let .failed(detail): "Capture verification incomplete: \(detail)"
    }
}
