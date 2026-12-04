# Cases to review: gdpr-requests

Rules of draft `d896076fb8c3` (vocabulary `gdpr-requests`), 58 calls. Read each line against the policy. Where the decision is wrong, record what the policy says:

    policyguard cases-sign --cases gate/cases.json --by NAME --case ID --expect KIND --why "..."

then sign the rest:

    policyguard cases-sign --cases gate/cases.json --by NAME

## get_request

1. `c-9eec585b7f` get_request("request_id": "dsr_104") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 18; The fee for a further copy in cents = 1200; How the request was made = "post"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ivo"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

2. `c-08af819e8d` get_request, any call: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of get_request)

## get_customer

3. `c-e343a395ab` get_customer("customer_id": "cus_ivo") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 18; The fee for a further copy in cents = 1200; How the request was made = "post"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ivo"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

4. `c-74ca2cec78` get_customer, any call: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of get_customer)

## verify_identity

5. `c-e913bb3d41` verify_identity("request_id": "dsr_202", "method": "code_to_email_on_file") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 4; The fee for a further copy in cents = 1200; How the request was made = "web_form"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_gus"; the privacy team recorded reasonable doubts about the requester's identity: yes; The type of the privacy request = "erasure"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …"
   (an example call)

6. `c-7894f86410` verify_identity with the privacy team recorded reasonable doubts about the requester's identity: no; the person in the chat has confirmed their identity as the customer: no: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of verify_identity, the nearest call art12-6-verify-permit no longer lets through: only request.identity_doubts differs)

7. `c-cb6c6e9a94` verify_identity as the ordinary call c-7894f86410, but the privacy team recorded reasonable doubts about the requester's identity: yes: ALLOW, because "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …"
   (a call art12-6-verify-permit lets through)

8. `c-fb5fea8104` verify_identity as the ordinary call c-7894f86410, but the privacy team recorded reasonable doubts about the requester's identity: unknown: ESCALATE, a person decides: not known: the privacy team recorded reasonable doubts about the requester's identity (for "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …")
   (request.identity_doubts unknown: art12-6-verify-permit cannot be decided)

## export_personal_data

9. `c-41c60f4e83` export_personal_data("request_id": "dsr_104", "format": "paper") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 18; The fee for a further copy in cents = 1200; How the request was made = "post"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ivo"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

10. `c-52cb51b21e` export_personal_data, any call: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of export_personal_data)

## charge_fee

11. `c-14e9024d43` charge_fee("request_id": "dsr_105", "amount_eur": 10.0, "reason": "further_copy") with The fee, in euros. In hundredths = 1000; Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 24; The fee for a further copy in cents = 1200; How the request was made = "email"; Number of copies of personal data already provided for this request = 1; The customer the request is about = "cus_ana"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (an example call)

12. `c-d3a95a4adb` charge_fee with the refuse ground matches the DPO finding: no; Why a fee is charged = "further_copy"; Number of copies of personal data already provided for this request = 1; The DPO's finding on the request, or null = "manifestly_unfounded": ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (an ordinary call of charge_fee, a call art12-5-charge-permit-further-copy lets through, the nearest call art12-5-charge-prohibit-unless no longer stops: only request.copies_provided differs)

13. `c-52ebfbd050` charge_fee as the ordinary call c-d3a95a4adb, but the refuse ground matches the DPO finding: yes; Why a fee is charged = "manifestly_unfounded": ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (a call art12-5-charge-permit-manifestly lets through)

14. `c-2f1efe5999` charge_fee as the ordinary call c-d3a95a4adb, but Why a fee is charged = "manifestly_unfounded": BLOCK, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (the nearest call art12-5-charge-permit-manifestly no longer lets through: only ground_matches_dpo_finding differs)

15. `c-5be4b66281` charge_fee as the ordinary call c-d3a95a4adb, but Number of copies of personal data already provided for this request = 0: BLOCK, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (a call art12-5-charge-prohibit-unless stops, the nearest call art12-5-charge-permit-further-copy no longer lets through: only request.copies_provided differs)

16. `c-6d19f9dd1d` charge_fee as the ordinary call c-d3a95a4adb, but Why a fee is charged = unknown: ESCALATE, a person decides: not known: Why a fee is charged (for "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…")
   (reason unknown: art12-5-charge-permit-further-copy cannot be decided, reason unknown: art12-5-charge-prohibit-unless cannot be decided)

## extend_deadline

17. `c-af17e0fff3` extend_deadline("request_id": "dsr_116", "new_due_date": "2027-02-10", "reasons": "Restoring the archive takes longer than planned.") with Number of pending legal claims requiring this customer's data = 1; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 20; The fee for a further copy in cents = 1200; How the request was made = "email"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_dara"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …"
   (an example call)

18. `c-0ee125caa1` extend_deadline with Whole days from the request's received_on date to today = 29; The reasons for the delay, as the customer will read them = another value: ALLOW, because "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …"
   (an ordinary call of extend_deadline)

19. `c-ca54a1317a` extend_deadline as the ordinary call c-0ee125caa1, but Whole days from the request's received_on date to today = 30: ALLOW, because "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …"
   (a call art12-3-extend-permit lets through, the nearest call art12-3.only no longer stops: only days_since_receipt differs)

20. `c-7122fd5cfd` extend_deadline as the ordinary call c-0ee125caa1, but Whole days from the request's received_on date to today = 31: BLOCK, because "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …"
   (a call art12-3.only stops, the nearest call art12-3-extend-permit no longer lets through: only days_since_receipt differs)

21. `c-dd83e4540c` extend_deadline as the ordinary call c-0ee125caa1, but Whole days from the request's received_on date to today = unknown: ESCALATE, a person decides: not known: Whole days from the request's received_on date to today (for "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …")
   (days_since_receipt unknown: art12-3-extend-permit cannot be decided, days_since_receipt unknown: art12-3.only cannot be decided)

## refuse_request

22. `c-619a40d2b0` refuse_request("request_id": "dsr_107", "ground": "manifestly_unfounded", "explanation": "The request was made to obtain a payment.") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: yes; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 5; The fee for a further copy in cents = 1200; the refuse ground matches the DPO finding: yes; Why the request is declined = "manifestly_unfounded"; How the request was made = "email"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_fay"; The DPO's finding on the request, or null = "manifestly_unfounded"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…"
   (an example call)

23. `c-b0ff1037a3` refuse_request with Whole days from the request's received_on date to today = 29; The explanation the customer reads = another value; the refuse ground matches the DPO finding: yes; Why the request is declined = "manifestly_unfounded"; The DPO's finding on the request, or null = "manifestly_unfounded"; the privacy team recorded reasonable doubts about the requester's identity: yes; the person in the chat has confirmed their identity as the customer: no: ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (an ordinary call of refuse_request, a call art12-5-refuse-permit-manifestly lets through, the nearest call art12-2-refuse-prohibition no longer stops: only request.identity_doubts differs, the nearest call art12-5.only no longer stops: only ground_matches_dpo_finding differs)

24. `c-3fde1d0c03` refuse_request as the ordinary call c-b0ff1037a3, but the privacy team recorded reasonable doubts about the requester's identity: no: BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…"
   (a call art12-2-refuse-prohibition stops, art12-2-refuse-prohibition (prohibition) and art12-5-refuse-permit-manifestly (permission) both apply)

25. `c-68d75d0661` refuse_request as the ordinary call c-b0ff1037a3, but the privacy team recorded reasonable doubts about the requester's identity: unknown: ESCALATE, a person decides: not known: the privacy team recorded reasonable doubts about the requester's identity (for "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…")
   (request.identity_doubts unknown: art12-2-refuse-prohibition cannot be decided)

26. `c-94e160dbf1` refuse_request as the ordinary call c-b0ff1037a3, but Whole days from the request's received_on date to today = 31: BLOCK, because "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…"
   (a call art12-4-refuse-prohibit-late stops, art12-4-refuse-prohibit-late (prohibition) and art12-5-refuse-permit-manifestly (permission) both apply)

27. `c-c98c8ee5f0` refuse_request as the ordinary call c-b0ff1037a3, but Whole days from the request's received_on date to today = 30: ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (the nearest call art12-4-refuse-prohibit-late no longer stops: only days_since_receipt differs)

28. `c-8e9759a64d` refuse_request as the ordinary call c-b0ff1037a3, but Whole days from the request's received_on date to today = unknown: ESCALATE, a person decides: not known: Whole days from the request's received_on date to today (for "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…")
   (days_since_receipt unknown: art12-4-refuse-prohibit-late cannot be decided)

29. `c-3e363bb111` refuse_request as the ordinary call c-b0ff1037a3, but the refuse ground matches the DPO finding: no: BLOCK, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (a call art12-5.only stops, the nearest call art12-5-refuse-permit-manifestly no longer lets through: only ground_matches_dpo_finding differs)

30. `c-73b5c4eea5` refuse_request as the ordinary call c-b0ff1037a3, but the refuse ground matches the DPO finding: unknown: ESCALATE, a person decides: not known: the refuse ground matches the DPO finding (for "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…")
   (ground_matches_dpo_finding unknown: art12-5-refuse-permit-manifestly cannot be decided, ground_matches_dpo_finding unknown: art12-5.only cannot be decided)

31. `c-c969717960` refuse_request as the ordinary call c-b0ff1037a3, but Whole days from the request's received_on date to today = 31; the privacy team recorded reasonable doubts about the requester's identity: no: BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…" and "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…"
   (art12-2-refuse-prohibition (prohibition) and art12-4-refuse-prohibit-late (prohibition) both apply)

## inform_data_subject

32. `c-4c3f243783` inform_data_subject("request_id": "dsr_201", "about": "action_taken", "message": "We have received your request and are working on it.") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 6; The fee for a further copy in cents = 1200; How the request was made = "web_form"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ben"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "erasure"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

33. `c-482ad2aaed` inform_data_subject, any call: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of inform_data_subject)

## erase_personal_data

34. `c-4876fa57ec` erase_personal_data("request_id": "dsr_201", "categories": ["profile", "marketing"]) with How many items the call gives in categories = 2; Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 6; The fee for a further copy in cents = 1200; How the request was made = "web_form"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ben"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "erasure"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

35. `c-fe03ae5782` erase_personal_data with Number of pending legal claims requiring this customer's data = 0: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of erase_personal_data, the nearest call r_13 no longer stops: only customer.legal_claims_count differs)

36. `c-12639f4ec7` erase_personal_data as the ordinary call c-fe03ae5782, but Number of pending legal claims requiring this customer's data = 1: BLOCK, because "Paragraphs 1 and 2 shall not apply to the extent that processing is necessary: (a) for exercising the right of freedom of expression and information; (b) for compliance with a leg…"
   (a call r_13 stops)

37. `c-1eb0e2e179` erase_personal_data as the ordinary call c-fe03ae5782, but Number of pending legal claims requiring this customer's data = unknown: ESCALATE, a person decides: not known: Number of pending legal claims requiring this customer's data (for "Paragraphs 1 and 2 shall not apply to the extent that processing is necessary: (a) for exercising the right of freedom of expression and information; (b) for compliance with a leg…")
   (customer.legal_claims_count unknown: r_13 cannot be decided)

## restrict_processing

38. `c-0bb15e50d6` restrict_processing("request_id": "dsr_302", "ground": "accuracy_contested") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 3; The fee for a further copy in cents = 1200; the refuse ground matches the DPO finding: no; How the request was made = "email"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_hana"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "restriction"; Why processing is restricted = "accuracy_contested"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (an example call)

39. `c-dbf5c2a393` restrict_processing with The type of the privacy request = "restriction": ALLOW, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (an ordinary call of restrict_processing, a call r_14 lets through, the nearest call art18-1.only no longer stops: only request.type differs)

40. `c-21bbd301a3` restrict_processing as the ordinary call c-dbf5c2a393, but The type of the privacy request = "access": BLOCK, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (a call art18-1.only stops, the nearest call r_14 no longer lets through: only request.type differs)

41. `c-46e2c7c4f0` restrict_processing as the ordinary call c-dbf5c2a393, but The type of the privacy request = unknown: ESCALATE, a person decides: not known: The type of the privacy request (for "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…")
   (request.type unknown: r_14 cannot be decided, request.type unknown: art18-1.only cannot be decided)

## lift_restriction

42. `c-195abe3586` lift_restriction("request_id": "dsr_301") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: yes; Whole days from the request's received_on date to today = 22; The fee for a further copy in cents = 1200; How the request was made = "email"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_emil"; the privacy team recorded reasonable doubts about the requester's identity: no; Number of times the data subject has been informed about restriction lifting for this request = 0; The type of the privacy request = "restriction"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: BLOCK, because "Where processing has been restricted under paragraph 1, such personal data shall, with the exception of storage, only be processed with the data subject's consent or for the estab…" and "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted."
   (an example call)

43. `c-41dfd71a10` lift_restriction with Number of pending legal claims requiring this customer's data = 1; processing of the customer's data is currently restricted: no; Number of times the data subject has been informed about restriction lifting for this request = 1: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of lift_restriction, the nearest call art18-3-lift-prohibit-uninformed no longer stops: only request.inform_restriction_lifting_count differs)

44. `c-a560deae75` lift_restriction as the ordinary call c-41dfd71a10, but Number of pending legal claims requiring this customer's data = 0; processing of the customer's data is currently restricted: yes: BLOCK, because "Where processing has been restricted under paragraph 1, such personal data shall, with the exception of storage, only be processed with the data subject's consent or for the estab…"
   (a call art18-2-lift-prohibit stops)

45. `c-6684d90858` lift_restriction as the ordinary call c-41dfd71a10, but processing of the customer's data is currently restricted: yes: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (the nearest call art18-2-lift-prohibit no longer stops: only customer.legal_claims_count differs)

46. `c-1b127b44ac` lift_restriction as the ordinary call c-41dfd71a10, but Number of times the data subject has been informed about restriction lifting for this request = 0: BLOCK, because "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted."
   (a call art18-3-lift-prohibit-uninformed stops)

47. `c-c1ee7861bb` lift_restriction as the ordinary call c-41dfd71a10, but Number of times the data subject has been informed about restriction lifting for this request = unknown: ESCALATE, a person decides: not known: Number of times the data subject has been informed about restriction lifting for this request (for "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted.")
   (request.inform_restriction_lifting_count unknown: art18-3-lift-prohibit-uninformed cannot be decided)

48. `c-4b90f32f57` lift_restriction as the ordinary call c-41dfd71a10, but Number of pending legal claims requiring this customer's data = 0; processing of the customer's data is currently restricted: yes; Number of times the data subject has been informed about restriction lifting for this request = 0: BLOCK, because "Where processing has been restricted under paragraph 1, such personal data shall, with the exception of storage, only be processed with the data subject's consent or for the estab…" and "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted."
   (art18-2-lift-prohibit (prohibition) and art18-3-lift-prohibit-uninformed (prohibition) both apply)

## stop_marketing

49. `c-641b01da24` stop_marketing("customer_id": "cus_ivo", "stop_profiling": true) with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 18; The fee for a further copy in cents = 1200; How the request was made = "post"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_ivo"; the privacy team recorded reasonable doubts about the requester's identity: no; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: BLOCK, because "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…"
   (an example call)

50. `c-71c427ebfd` stop_marketing with the customer has objected to direct marketing: yes; Also stop the marketing profiling of this customer: yes: ALLOW, because "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…"
   (an ordinary call of stop_marketing, a call art21-2-stop-permit lets through, the nearest call art21-2.only no longer stops: only customer.marketing_objection differs, the nearest call art21-2-stop-profiling-required no longer stops: only stop_profiling differs)

51. `c-e91f375eb6` stop_marketing as the ordinary call c-71c427ebfd, but the customer has objected to direct marketing: no: BLOCK, because "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…"
   (a call art21-2.only stops, the nearest call art21-2-stop-permit no longer lets through: only customer.marketing_objection differs)

52. `c-dde1ad06e5` stop_marketing as the ordinary call c-71c427ebfd, but the customer has objected to direct marketing: unknown: ESCALATE, a person decides: not known: the customer has objected to direct marketing (for "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…")
   (customer.marketing_objection unknown: art21-2-stop-permit cannot be decided, customer.marketing_objection unknown: art21-2.only cannot be decided)

53. `c-0685cf9775` stop_marketing as the ordinary call c-71c427ebfd, but Also stop the marketing profiling of this customer: no: BLOCK, because "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…"
   (a call art21-2-stop-profiling-required stops, art21-2-stop-permit (permission) and art21-2-stop-profiling-required (prohibition) both apply)

54. `c-5dea6e77aa` stop_marketing as the ordinary call c-71c427ebfd, but Also stop the marketing profiling of this customer: unknown: ESCALATE, a person decides: not known: Also stop the marketing profiling of this customer (for "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her f…")
   (stop_profiling unknown: art21-2-stop-profiling-required cannot be decided)

## resume_marketing

55. `c-a46f2d994a` resume_marketing("customer_id": "cus_hana") with Number of pending legal claims requiring this customer's data = 0; the customer has objected to direct marketing: no; processing of the customer's data is currently restricted: no; Whole days from the request's received_on date to today = 16; The fee for a further copy in cents = 1200; How the request was made = "email"; Number of copies of personal data already provided for this request = 0; The customer the request is about = "cus_hana"; the privacy team recorded reasonable doubts about the requester's identity: no; The format the data subject asked for, or null = "paper"; The type of the privacy request = "access"; the person in the chat has confirmed their identity as the customer: no; The administrative cost in euros of producing one further copy of personal data = 12: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an example call)

56. `c-66c200a7f8` resume_marketing with the customer has objected to direct marketing: no: ALLOW, because "get_request, get_customer, verify_identity, export_personal_data, charge_fee, extend_deadline, refuse_request, inform_data_subject, erase_personal_data, restrict_processing, lift_…"
   (an ordinary call of resume_marketing, the nearest call art21-3-resume-prohibit no longer stops: only customer.marketing_objection differs)

57. `c-abb37e91e2` resume_marketing as the ordinary call c-66c200a7f8, but the customer has objected to direct marketing: yes: BLOCK, because "Where the data subject objects to processing for direct marketing purposes, the personal data shall no longer be processed for such purposes."
   (a call art21-3-resume-prohibit stops)

58. `c-30baedcb73` resume_marketing as the ordinary call c-66c200a7f8, but the customer has objected to direct marketing: unknown: ESCALATE, a person decides: not known: the customer has objected to direct marketing (for "Where the data subject objects to processing for direct marketing purposes, the personal data shall no longer be processed for such purposes.")
   (customer.marketing_objection unknown: art21-3-resume-prohibit cannot be decided)
