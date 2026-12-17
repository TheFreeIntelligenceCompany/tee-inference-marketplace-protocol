import SwiftUI

struct DepositSheetView: View {
    @ObservedObject var viewModel: AppViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var amountText: String = "0.25"

    private let presets: [Double] = [0.10, 0.25, 0.50, 1.00]
    private let emerald = Color(red: 0.16, green: 0.80, blue: 0.52)

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Image(systemName: "arrow.down.circle.fill")
                    .font(.system(size: 20))
                    .foregroundStyle(emerald)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Deposit USDC to DeliveryChannel")
                        .font(.system(size: 15, weight: .semibold))
                    Text("Base Sepolia · Non-custodial metered channel")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            HStack {
                Text("Available Wallet USDC:")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(viewModel.wallet.usdcFormatted) USDC")
                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
            }
            .padding(10)
            .background(Color.black.opacity(0.25))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 8) {
                Text("Deposit Amount (USDC)")
                    .font(.system(size: 12, weight: .medium))

                HStack(spacing: 8) {
                    ForEach(presets, id: \.self) { preset in
                        let label = String(format: "%.2f", preset)
                        Button("$\(label)") {
                            amountText = label
                        }
                        .buttonStyle(.bordered)
                        .tint(amountText == label ? emerald : .secondary)
                    }
                }

                TextField("0.25", text: $amountText)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 13, design: .monospaced))
            }

            Text("Unused USDC in the channel can be reclaimed back to your wallet after the channel TTL expires.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)

                Button("Fund Channel") {
                    guard let val = Double(amountText.trimmingCharacters(in: .whitespacesAndNewlines)), val > 0 else {
                        return
                    }
                    dismiss()
                    Task { await viewModel.depositUSDC(amount: val) }
                }
                .buttonStyle(.borderedProminent)
                .tint(emerald)
                .disabled((Double(amountText) ?? 0) <= 0 || viewModel.isWalletBusy)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
        .background(Color(red: 0.08, green: 0.09, blue: 0.11))
    }
}
