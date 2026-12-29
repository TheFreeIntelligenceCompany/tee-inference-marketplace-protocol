import SwiftUI

struct AttestationSheetView: View {
    @ObservedObject var viewModel: AppViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var copiedField: String?

    private let emerald = Freepi.live

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Image(systemName: viewModel.attestation.status == .verified ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                    .font(.system(size: 22))
                    .foregroundStyle(viewModel.attestation.status == .verified ? emerald : .orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Hardware TEE Attestation")
                        .font(.system(size: 16, weight: .semibold))
                    Text(viewModel.attestation.summary)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Re-verify") {
                    Task { await viewModel.verifyEnclave() }
                }
                .disabled(viewModel.attestation.status == .checking)

                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    hashRow(
                        title: "Intel TDX MRTD (Pinned Enclave Firmware)",
                        value: viewModel.attestation.mrtd ?? TIMPConfig.pinnedMRTD,
                        badge: viewModel.attestation.mrtdMatchesPin ? "MATCH" : "UNVERIFIED",
                        badgeOK: viewModel.attestation.mrtdMatchesPin
                    )

                    hashRow(
                        title: "Intel TDX RTMR0–2 (VM, Kernel & Root Filesystem)",
                        value: viewModel.attestation.bootRTMRs ?? "Not yet fetched",
                        badge: viewModel.attestation.bootRTMRsMatchPins ? "MATCH" : "UNVERIFIED",
                        badgeOK: viewModel.attestation.bootRTMRsMatchPins
                    )

                    hashRow(
                        title: "Intel TDX RTMR3 (Runtime Container Measurement)",
                        value: viewModel.attestation.rtmr3 ?? "Not yet fetched",
                        badge: viewModel.attestation.rtmr3MatchesPin ? "MATCH" : "UNVERIFIED",
                        badgeOK: viewModel.attestation.rtmr3MatchesPin
                    )

                    hashRow(
                        title: "Enclave TLS Key SHA-256 (from the proxy's verified quote)",
                        value: viewModel.attestation.tlsKeySHA256 ?? "Shown after the proxy has connected",
                        badge: viewModel.attestation.status == .verified ? "VERIFIED" : "PENDING",
                        badgeOK: viewModel.attestation.status == .verified
                    )

                    hashRow(
                        title: "NVIDIA H200 Confidential Computing",
                        value: "Checked at boot by the measured dstack image, not by this app",
                        badge: "INFO",
                        badgeOK: false
                    )

                    hashRow(
                        title: "Enclave Endpoint",
                        value: TIMPConfig.enclaveBaseURL.absoluteString,
                        badge: "BASE MAINNET",
                        badgeOK: true
                    )
                }
            }
        }
        .padding(20)
        .frame(width: 640, height: 560)
        .background(Color(red: 0.08, green: 0.09, blue: 0.11))
    }

    private func hashRow(title: String, value: String, badge: String, badgeOK: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.9))
                Spacer()
                Text(badge)
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background((badgeOK ? emerald : Color.orange).opacity(0.18))
                    .foregroundStyle(badgeOK ? emerald : .orange)
                    .clipShape(Capsule())
            }

            HStack(alignment: .top, spacing: 8) {
                Text(value)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button {
                    viewModel.copyToPasteboard(value)
                    copiedField = title
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                        if copiedField == title { copiedField = nil }
                    }
                } label: {
                    Image(systemName: copiedField == title ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 11))
                        .foregroundStyle(copiedField == title ? emerald : .secondary)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(12)
        .background(Color.black.opacity(0.25))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color.white.opacity(0.08), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}
