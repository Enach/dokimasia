"""French region regression tests for existing detection entry points."""
import unittest
from email.message import EmailMessage
from dokimasia import (
    baseline, brand_domains, classify, detection_packs, escalation, features,
    imap_context, relation_facts, signals, taxonomy,
)


class FrenchDetectionTests(unittest.TestCase):
    def test_french_tactics_require_multiple_cues_and_external_link(self):
        rules = detection_packs.load_tactic_packs(("tactics_community",))
        examples = (
            ("ameli", "Carte Vitale", "Veuillez renouveler votre carte."),
            ("caf", "Prime CAF", "Confirmer vos coordonnées bancaires."),
            ("impots", "Remboursement d'impôt", "Confirmer votre carte bancaire."),
            ("chronopost", "Chronopost", "Régler les frais de livraison."),
            ("antai", "Avis de contravention", "Régler votre amende."),
            ("critair", "Crit’Air", "Pour éviter une majoration, suivez le lien."),
        )
        for name, subject, body in examples:
            with self.subTest(name=name):
                hit_id = f"fr_{name}_impersonation"
                hits = detection_packs.evaluate_tactic_rules(rules, subject=subject, body=body,
                                                            has_external_link=True, lang="fr")
                self.assertIn(hit_id, [hit["id"] for hit in hits])
                self.assertTrue(all(hit["severity"] == "soft" for hit in hits))
                self.assertNotIn(hit_id, [hit["id"] for hit in detection_packs.evaluate_tactic_rules(
                    rules, subject=subject, body=body, has_external_link=False, lang="fr")])
                self.assertNotIn(hit_id, [hit["id"] for hit in detection_packs.evaluate_tactic_rules(
                    rules, subject=subject, body="Bonjour", has_external_link=True, lang="fr")])

    def test_french_brands_do_not_share_government_or_consumer_domain_trust(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        self.assertIn("ameli.fr", brands["Ameli"])
        self.assertIn("assurance-maladie.fr", brands["Ameli"])
        self.assertIn("certificat-air.gouv.fr", brands["Crit'Air"])
        self.assertEqual(features.registrable_domain("www.impots.gouv.fr"), "impots.gouv.fr")
        self.assertNotEqual(features.registrable_domain("www.impots.gouv.fr"),
                            features.registrable_domain("www.certificat-air.gouv.fr"))
        for domain in ("orange.fr", "outlook.fr", "live.fr", "yahoo.fr", "hotmail.fr"):
            self.assertTrue(features.is_shared_sender_domain(domain))
        for text in ("Credit Agricole", "Cre\u0301dit Agricole", "Crédi\u200bt Agr\u0456cole"):
            self.assertTrue(features.mentions_brand(text, ("Crédit Agricole",)))
        self.assertFalse(features.mentions_brand("Crédit Agricoles", ("Crédit Agricole",)))
        self.assertTrue(features.mentions_brand("Caisse d'Epargne", ("Caisse d'Épargne",)))
        obfuscated = signals.rule_signals(self._mail("orange.fr", "Crédi\u200bt Agr\u0456cole"),
                                          brand_domains=brands)
        self.assertIn("mixed_script_display", obfuscated["signal_codes"])
        self.assertIn("brand_mismatch", obfuscated["signal_codes"])
        self.assertTrue(features.is_shared_mailbox_domain("laposte.net"))
        self.assertNotIn("laposte.net", brands["La Poste"])

    def test_french_callback_flood_and_subject_prefixes(self):
        body = "Renouvellement automatique. Appelez-nous immédiatement au 01 23 45 67 89."
        callback = features.extract_callback_signals(body)
        self.assertTrue(callback["matched"])
        self.assertNotIn("01 23 45 67 89", str(callback))
        self.assertFalse(features.extract_callback_signals(body + " https://example.test/")["matched"])
        self.assertTrue(features.is_security_or_financial_alert("Alerte de sécurité", ""))
        self.assertEqual(features.subject_key("TR: Rép: Votre facture"), "votre facture")
        self.assertTrue(features.has_reply_prefix("Réf: Votre facture"))
        self.assertFalse(features.has_reply_prefix("TR: Votre facture"))

    def test_french_taxonomy_and_untrusted_context(self):
        examples = (
            ("TR: Rép: confirmation de rendez-vous", "appointment"),
            ("Contrat d’assurance", "insurance/policy"),
            ("Avis d’imposition", "government/tax"),
            ("Offre d'emploi", "work/recruiting"),
            ("Lettre d'information", "newsletter/marketing"),
        )
        for subject, intent in examples:
            with self.subTest(subject=subject):
                msg = EmailMessage()
                msg['Subject'] = subject
                self.assertEqual(baseline.normalise_subject_key(subject), relation_facts.normalise(subject))
                self.assertEqual(baseline.live_shape(msg, "sender@example.test", "example.test")[1], intent)
                _, hit = relation_facts.header_form(subject, "sender@example.test", "example.test", "text/plain", False, False, "i")
                self.assertEqual(hit[0], intent)
        self.assertNotEqual(taxonomy.rule_intent({"subj_key": "manufacture of furniture", "has_attach": True}), ("invoice", "invoice-subject-fr"))
        self.assertEqual(taxonomy.rule_intent({"from_dom": "ameli.fr"})[0], "healthcare")
        block, nonce = imap_context.format_untrusted_context({"thread_messages": [
            {"subject": "Bonjour", "from_addr": "sender@example.test", "excerpt": "Texte"}
        ]}, lang="fr")
        self.assertIn("DONNÉES NON FIABLES", block)
        self.assertIn(f"<UNTRUSTED_IMAP_HISTORY_{nonce}>", block)
        self.assertIn(f"</UNTRUSTED_IMAP_HISTORY_{nonce}>", block)
        self.assertIn("Objet : Bonjour", block)

    @staticmethod
    def _mail(domain, display="Newsletter", subject="Bonjour", href=""):
        msg = EmailMessage()
        msg["From"] = f"{display} <notice@{domain}>"
        msg["Subject"] = subject
        msg["Authentication-Results"] = f"mail.example.com; dmarc=pass header.from={domain}; spf=pass; dkim=pass"
        if href:
            msg.set_content(f'<a href="{href}">https://assurance-maladie.fr/</a>', subtype="html")
        else:
            msg.set_content("Bonjour, voici les dernières nouvelles.")
        return msg

    def test_authenticated_french_owners_and_failed_brand_auth(self):
        french = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brand_domains.load_brand_packs(("global", "fr")),
                    contextual_lookalike_domains=brand_domains.flatten(french))
        for name, domains in french.items():
            for domain in domains:
                with self.subTest(name=name, domain=domain):
                    msg = self._mail(domain, name)
                    self.assertEqual(signals.rule_signals(msg, **opts)["floor"], "safe")
        msg = self._mail("ameli.fr", "Ameli")
        msg.replace_header("Authentication-Results",
                           "mail.example.com; dmarc=fail header.from=ameli.fr; spf=fail; dkim=fail")
        failed = signals.rule_signals(msg, **opts)
        self.assertIn("brand_dmarc_fail", failed["signal_codes"])
        self.assertTrue(failed["hard"])

    def test_french_regional_lookalikes_require_context_but_preserve_legacy_floors(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        contextual = brand_domains.flatten(brand_domains.load_brand_packs(("fr",)))
        opts = dict(brand_domains=brands, contextual_lookalike_domains=contextual)
        for domain in ("enac.fr", "edf.org", "caf.com", "engine.com", "party.com"):
            with self.subTest(domain=domain):
                plain = signals.rule_signals(self._mail(domain), **opts)
                self.assertFalse(plain["hard"], plain["hard_hits"])
                self.assertEqual(plain["floor"], "review")
                self.assertIn("lookalike_domain_soft", plain["signal_codes"])
        impersonation = signals.rule_signals(self._mail("enac.fr", "FNAC"), **opts)
        self.assertTrue(impersonation["hard"])
        self.assertIn("lookalike_domain", impersonation["signal_codes"])
        # Upstream treats a nonvisual, authenticated distance-1 match as
        # review even for an explicit target. Exact SLD variants stay hard.
        explicit = signals.rule_signals(self._mail("enac.fr"), brand_domains=brands)
        self.assertIn("lookalike_domain_soft", explicit["signal_codes"])
        self.assertTrue(signals.rule_signals(self._mail("edf.org"), brand_domains=brands)["hard"])
        legacy = signals.rule_signals(self._mail("abnamr0.nl"), brand_domains={"ABN AMRO": ("abnamro.nl",)}, contextual_lookalike_domains=contextual)
        self.assertTrue(legacy["hard"])
        qr = signals.rule_signals(self._mail("sender.example"), qr_hosts=["enac.fr"], **opts)
        self.assertFalse(qr["hard"], qr["hard_hits"])
        ocr = signals.rule_signals(self._mail("sender.example"), attachment_findings={"ocr_link_hosts": ["enac.fr"], "ocr_text_excerpt": "FNAC"}, **opts)
        self.assertIn("ocr_lookalike_domain", ocr["signal_codes"])
        self.assertTrue(ocr["hard"])

    def test_regional_spoof_cues_and_unauthenticated_domains_stay_hard(self):
        brands = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brands, contextual_lookalike_domains=brand_domains.flatten(brands))
        for domain in ("amel1.fr", "ameli-paiement.fr", "credit-agricole.net"):
            with self.subTest(domain=domain):
                sender = signals.rule_signals(self._mail(domain), **opts)
                self.assertTrue(sender["hard"])
                self.assertIn("lookalike_domain", sender["signal_codes"])
                qr = signals.rule_signals(self._mail("example.org"), qr_hosts=[domain], **opts)
                self.assertIn("qr_lookalike_domain", qr["signal_codes"])
                self.assertTrue(qr["hard"])
        unverified = self._mail("caf.com")
        del unverified["Authentication-Results"]
        self.assertTrue(signals.rule_signals(unverified, **opts)["hard"])
        claimed = self._mail("caf.com")
        claimed.set_content("Votre dossier CAF est disponible.")
        self.assertTrue(signals.rule_signals(claimed, **opts)["hard"])

    def test_regional_collision_rechecks_the_first_sensitive_request(self):
        brands = brand_domains.load_brand_packs(("fr",))
        opts = dict(brand_domains=brands, contextual_lookalike_domains=brand_domains.flatten(brands))
        for pivot in (False, True):
            with self.subTest(pivot=pivot):
                for turn in range(3):
                    request = pivot and turn == 2
                    msg = self._mail("caf.com")
                    if request:
                        msg.set_content("Veuillez confirmer votre mot de passe.")
                    sig = signals.rule_signals(msg, history_hits=turn, sent_to=turn, **opts)
                    verdict = classify.Verdict(verdict="safe", confidence=0.9, asks_for={"credentials": request})
                    final, decision = escalation.contact_decision(verdict, sig, {"evidence": []})
                    self.assertEqual(final["hard"], request)
                    self.assertEqual(decision.level, 2 if request else 1)
                    code = "lookalike_domain" if request else "lookalike_domain_soft"
                    self.assertIn(code, final["signal_codes"])
                    self.assertNotIn("mot de passe", str(decision.reasons))

    def test_french_reply_route_requires_an_independent_sender_for_compound_veto(self):
        for sender, independent in (("example.org", True), ("orange.fr", False)):
            with self.subTest(sender=sender):
                msg = self._mail(sender)
                self.assertNotIn("freemail_reply_to", signals.rule_signals(msg)["signal_codes"])
                msg["Reply-To"] = "support@laposte.net"
                sig = signals.rule_signals(msg, history_hits=5, sent_to=4)
                self.assertIn("freemail_reply_to", sig["signal_codes"])
                self.assertEqual(bool(sig.get("independent_reply_redirect")), independent)

    def test_same_verified_french_brand_aliases_do_not_break_sister_link(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        self.assertEqual(signals.brand_owners("assurance-maladie.fr", brands), {"ameli"})
        self.assertEqual(signals.brand_owners("ameli.fr", brands), {"ameli"})
        safe = signals.rule_signals(self._mail("app.assurance-maladie.fr", "Assurance Maladie", href="https://ameli.fr/"), brand_domains=brands)
        self.assertFalse(safe["hard"], safe["hard_hits"])
        bad = signals.rule_signals(self._mail("app.assurance-maladie.fr", "Assurance Maladie", href="https://fake.example/"), brand_domains=brands)
        self.assertIn("link_text_mismatch", bad["signal_codes"])
        self.assertTrue(bad["hard"])
        brands["Assurance Maladie"] += ("unrelated.example",)
        self.assertEqual(signals.brand_owners("ameli.fr", brands), {"ameli", "assurance maladie"})

    def test_contextual_link_candidate_retains_human_approval_without_bypassing_impersonation(self):
        brands = brand_domains.load_brand_packs(("global", "fr"))
        contextual = brand_domains.flatten(brand_domains.load_brand_packs(("fr",)))
        opts = dict(brand_domains=brands, contextual_lookalike_domains=contextual)
        msg = self._mail("unrelated-example.com")
        msg.set_content('<a href="https://enac.fr/">https://unrelated-example.com/</a>', subtype="html")
        before = signals.rule_signals(msg, **opts)
        self.assertIn("link_text_mismatch", before["signal_codes"])
        self.assertTrue(before["hard"])
        self.assertEqual(before["link_host_candidates"][0]["href_host"], "enac.fr")
        approved = dict(trusted_link_hosts=[("unrelated-example.com", "enac.fr")])
        self.assertFalse(signals.rule_signals(msg, **opts, **approved)["hard"])
        msg.replace_header("Subject", "FNAC")
        after = signals.rule_signals(msg, **opts, **approved)
        self.assertTrue(after["hard"])
        self.assertIn("link_text_mismatch", after["signal_codes"])
        self.assertNotIn("link_host_candidates", after)
