#!/usr/bin/env python3
"""Threat model of a small checkout system, as code (project 79, OWASP pytm).

    python checkout.py --json out.json     the threats pytm finds
    python checkout.py --dfd | dot -Tpng   the data flow diagram

KBX_MODEL picks the version of the model:
    as-is      what the system looks like today: defaults everywhere, plain HTTP inside
    scoped     the same, with assumptions that rule out threats which cannot apply (no XML, no PHP, ...)
    hardened   scoped, plus the controls the team committed to (TLS 1.2+, validation, authN/Z, ...)
Every control declared here is a claim about the code: a reviewer should be able to find it there.
"""
import os
from pytm import (TM, Actor, Assumption, Boundary, Classification, Data, Dataflow, Datastore, Lambda, Process,
                  Server, TLSVersion)

MODEL = os.environ.get("KBX_MODEL", "as-is")
SCOPED, HARDENED = MODEL in ("scoped", "hardened"), MODEL == "hardened"

tm = TM("Checkout")
tm.description = f"Online shop checkout: browser, web app, payment service, order database ({MODEL})"
tm.isOrdered = True
tm.mergeResponses = True

internet = Boundary("Internet")
dmz = Boundary("DMZ")
internal = Boundary("Internal network")
provider = Boundary("Payment provider")

customer = Actor("Customer", inBoundary=internet)
web = Server("Web app", inBoundary=dmz, OS="Linux", protocol="HTTPS" if HARDENED else "HTTP", port=443 if HARDENED else 80)
payments = Process("Payment service", inBoundary=internal)
orders = Datastore("Orders DB", inBoundary=internal, isSQL=True, storesPII=True, storesSensitiveData=True)
psp = Server("Card processor", inBoundary=provider, protocol="HTTPS", port=443)
notify = Lambda("Receipt mailer", inBoundary=internal)

card = Data("Card number", classification=Classification.SECRET, isPII=True, isStored=False, isSourceEncryptedAtRest=False)
order = Data("Order and address", classification=Classification.RESTRICTED, isPII=True, isStored=True)
session = Data("Session cookie", classification=Classification.SENSITIVE, isCredentials=True)

flows = [
    Dataflow(customer, web, "Checkout form", protocol="HTTPS", dstPort=443, data=[card, order, session]),
    Dataflow(web, payments, "Charge request", protocol="HTTPS" if HARDENED else "HTTP", dstPort=8443 if HARDENED else 8080, data=card),
    Dataflow(payments, psp, "Authorize card", protocol="HTTPS", dstPort=443, data=card),
    Dataflow(payments, orders, "Save order", protocol="PostgreSQL", dstPort=5432, data=order),
    Dataflow(payments, notify, "Send receipt", protocol="HTTPS", dstPort=443, data=order),
]

if SCOPED:
    # Threats that cannot apply to this system, ruled out with the reason written down next to them.
    no_xml = Assumption("No XML or SOAP anywhere: all APIs are JSON", exclude=["INP19", "INP21", "INP22", "INP34"])
    no_php = Assumption("No PHP: Python services only", exclude=["INP16"])
    no_registry = Assumption("Linux containers, no Windows registry", exclude=["AC08"])
    no_ldap = Assumption("No LDAP: customers sign in with the shop's own accounts", exclude=["INP09"])
    for e in (web, payments, notify, orders):
        e.assumptions = [no_xml, no_php, no_registry, no_ldap]
    # The card processor's own servers are its responsibility (PCI DSS attestation on file); the flow to it is ours.
    psp.inScope = False

if HARDENED:
    for e in (web, payments, notify):
        c = e.controls
        for name in ("validatesInput", "sanitizesInput", "encodesOutput", "authenticatesSource", "authorizesSource",
                     "hasAccessControl", "implementsAuthenticationScheme", "usesStrongSessionIdentifiers",
                     "validatesHeaders", "encodesHeaders", "implementsStrictHTTPValidation", "handlesResourceConsumption",
                     "isResilient", "isHardened", "implementsServerSideValidation", "providesIntegrity",
                     "checksInputBounds", "validatesContentType", "invokesScriptFilters", "implementsPOLP",
                     "usesParameterizedInput", "implementsNonce", "disablesDTD", "usesSecureFunctions",
                     "implementsCSRFToken", "verifySessionIdentifiers", "encryptsCookies", "encryptsSessionData",
                     "definesConnectionTimeout", "disablesiFrames", "usesCodeSigning", "authenticatesDestination",
                     "checksDestinationRevocation"):
            setattr(c, name, True)
        c.usesEncryptionAlgorithm = "AES"
        e.maxClassification = Classification.SECRET
    # Every service listens on TLS only: pytm gives each flow the encryption of the element it goes to.
    for e in (web, payments, notify, orders, psp):
        e.controls.isEncrypted = True
        e.controls.providesIntegrity = True
        e.minTLSVersion = TLSVersion.TLSv12
    for e in (web, payments, notify, psp):
        e.protocol = "HTTPS"
    orders.protocol = "PostgreSQL over TLS"
    oc = orders.controls
    for name in ("hasAccessControl", "authorizesSource", "implementsPOLP", "validatesInput", "isEncryptedAtRest",
                 "handlesResourceConsumption"):
        setattr(oc, name, True)
    oc.usesEncryptionAlgorithm = "AES"
    orders.maxClassification = Classification.RESTRICTED
    psp.maxClassification = Classification.SECRET
    customer.controls.authenticatesDestination = True     # the browser checks the shop's certificate
    customer.maxClassification = Classification.SECRET     # it is the customer's own card
    for f in flows:
        f.maxClassification = Classification.SECRET          # every channel is approved for card data (PCI scope)
        f.tlsVersion = TLSVersion.TLSv13
        f.controls.implementsAuthenticationScheme = True
        f.controls.authorizesSource = True
        f.controls.providesIntegrity = True

tm.process()
