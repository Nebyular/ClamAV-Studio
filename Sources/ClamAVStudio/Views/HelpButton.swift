import SwiftUI

struct HelpButton: View {
    var title: String
    var message: String
    @State private var isPresented = false

    var body: some View {
        Button {
            isPresented.toggle()
        } label: {
            Image(systemName: "info.circle")
                .imageScale(.medium)
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.secondary)
        .help(title)
        .accessibilityLabel("About \(title)")
        .popover(isPresented: $isPresented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                Text(title)
                    .font(.headline)
                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .frame(width: 300, alignment: .leading)
        }
    }
}

struct FieldLabel: View {
    var title: String
    var helpTitle: String?
    var helpMessage: String?

    init(_ title: String, helpTitle: String? = nil, helpMessage: String? = nil) {
        self.title = title
        self.helpTitle = helpTitle
        self.helpMessage = helpMessage
    }

    var body: some View {
        HStack(spacing: 6) {
            Text(title)
            if let helpTitle, let helpMessage {
                HelpButton(title: helpTitle, message: helpMessage)
            }
        }
    }
}
