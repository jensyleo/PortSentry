import AppKit
import SignalCore
import ImageIO
import UniformTypeIdentifiers

/// Keeps a private copy of every picture chosen as a notification icon, so the icon
/// survives the original being moved or deleted. Each copy is re-encoded as a PNG of at most
/// 512 px; everything lives in Port Sentry's own Application Support folder.
struct CustomIconLibrary {
    let directory: URL
    private let maximumPixelSize = 512
    private static let maximumFileSize = 50 * 1024 * 1024

    static func standard() -> CustomIconLibrary? {
        guard let base = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                      appropriateFor: nil, create: false) else { return nil }
        return CustomIconLibrary(directory: base.appending(path: "PortSentry/CustomIcons"))
    }

    enum ImportError: LocalizedError {
        case tooLarge, notAnImage, couldNotSave
        var errorDescription: String? {
            switch self {
            case .tooLarge: return "That file is too large to use as an icon."
            case .notAnImage: return "That file is not a picture Port Sentry can read."
            case .couldNotSave: return "The picture could not be saved."
            }
        }
    }

    /// Copies a picture in and returns the path of the copy.
    func importImage(from source: URL) throws -> String {
        let size = (try? source.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
        guard size <= Self.maximumFileSize else { throw ImportError.tooLarge }
        guard size > 0, let image = Self.decode(source, maximumPixelSize: maximumPixelSize) else { throw ImportError.notAnImage }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let destination = directory.appending(path: "\(UUID().uuidString).png")
        guard let writer = CGImageDestinationCreateWithURL(destination as CFURL, UTType.png.identifier as CFString, 1, nil)
        else { throw ImportError.couldNotSave }
        CGImageDestinationAddImage(writer, image, nil)
        guard CGImageDestinationFinalize(writer) else { throw ImportError.couldNotSave }
        return destination.path
    }

    private static func decode(_ url: URL, maximumPixelSize: Int) -> CGImage? {
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil), CGImageSourceGetCount(source) > 0 else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: maximumPixelSize,
            kCGImageSourceCreateThumbnailWithTransform: true,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }
}

/// Asks for a picture and stores it as one notice's icon.
@MainActor
enum CustomIconChooser {
    static func choose(for event: String, in category: NotificationCategory, store: IconOverrideStore) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.prompt = "Use as Icon"
        panel.message = "Choose an image for this notification. Port Sentry keeps its own copy, so the original can be moved or deleted afterwards."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            guard let library = CustomIconLibrary.standard() else { throw CustomIconLibrary.ImportError.couldNotSave }
            store.setOverride(.file(try library.importImage(from: url)), for: event, in: category)
        } catch {
            let alert = NSAlert()
            alert.messageText = "This picture cannot be used as an icon"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }
}
