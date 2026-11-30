import Foundation
import Observation

/// HTTPS filtering as the owner has set it, and what follows from changing it: the setting
/// is saved, the tunnel restarts with it, and it is turned off again whenever iOS does not
/// trust the Tollgate certificate, since filtering with an untrusted root breaks every
/// filtered site.
@MainActor
@Observable
final class FilteringModel {
    private(set) var httpsFiltering = CoreConfig.load().mitmEnabled

    @ObservationIgnored private let tunnel: TunnelController
    @ObservationIgnored private let certificate: CertificateManager

    init(tunnel: TunnelController, certificate: CertificateManager) {
        self.tunnel = tunnel
        self.certificate = certificate
    }

    /// Sets the switch, saves the setting and restarts the tunnel with it. Learned pins are
    /// kept when the owner turns filtering off and on, since they were learned with a
    /// trusted certificate; they are cleared only when filtering is turned on after the app
    /// turned it off because the certificate was not trusted
    /// (`TunnelController.learnedPinsMayBeWrong`).
    func setHttpsFiltering(_ enabled: Bool) {
        guard httpsFiltering != enabled else { return }
        httpsFiltering = enabled
        var config = CoreConfig.load()
        guard config.mitmEnabled != enabled else { return }
        config.mitmEnabled = enabled
        do {
            try config.save()
        } catch {
            tunnel.showError("HTTPS filtering: \(error.localizedDescription)")
            httpsFiltering = !enabled
            return
        }
        Task {
            let clearPins = enabled && TunnelController.learnedPinsMayBeWrong
            await tunnel.restartIfRunning(clearingLearnedPins: clearPins)
            if enabled, tunnel.status == .connected,
               await TunnelController.httpsBrokenByUntrustedCertificate() {
                turnOffForUntrustedCertificate()
                tunnel.showError("HTTPS filtering was turned off: iOS does not trust the Tollgate certificate for websites yet. Turn on full trust in Settings, General, About, Certificate Trust Settings.")
            }
        }
    }

    /// Turns HTTPS filtering off when the certificate is not trusted. Only after a real
    /// trust check: at launch the scene can become active before the certificate is loaded,
    /// and "not checked yet" must not turn the setting off.
    func enforceTrust() {
        guard certificate.evaluated else { return }
        if httpsFiltering, !certificate.trusted { turnOffForUntrustedCertificate() }
    }

    /// Turns HTTPS filtering off because iOS does not trust the Tollgate certificate, and
    /// records that for the learned pins: while the certificate was untrusted, apps rejected
    /// every intercepted connection, so pins learned then may name hosts that do not pin.
    /// The next time filtering is turned on clears them. Recorded before the switch changes,
    /// so the record is there before the restart the change starts.
    private func turnOffForUntrustedCertificate() {
        TunnelController.noteUntrustedCertificate()
        setHttpsFiltering(false)
    }
}
