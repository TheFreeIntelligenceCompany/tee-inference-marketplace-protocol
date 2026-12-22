import SwiftUI

struct ContentView: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        NavigationSplitView {
            SidebarView(viewModel: viewModel)
                .navigationSplitViewColumnWidth(min: 310, ideal: 335, max: 380)
        } detail: {
            ChatView(viewModel: viewModel)
        }
        .navigationSplitViewStyle(.balanced)
        .background(Color(red: 0.06, green: 0.07, blue: 0.09))
        .sheet(isPresented: $viewModel.showAttestationSheet) {
            AttestationSheetView(viewModel: viewModel)
        }
        .sheet(isPresented: $viewModel.showDepositSheet) {
            DepositSheetView(viewModel: viewModel)
        }
    }
}
