# Cases to review: gdpr-requests

Rules of draft `84fee115b623` (vocabulary `gdpr-requests`), 54 calls. Read each line against the policy. Where the decision is wrong, record what the policy says:

    policyguard cases-sign --cases gate/cases.json --by NAME --case ID --expect KIND --why "..."

then sign the rest:

    policyguard cases-sign --cases gate/cases.json --by NAME

## get_request

1. `c-9eec585b7f` get_request("request_id": "dsr_104") with Customer the request is about = "cus_ivo"; Type of the privacy request = "access": ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

2. `c-08af819e8d` get_request, any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of get_request)

## get_customer

3. `c-e343a395ab` get_customer("customer_id": "cus_ivo"), any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

4. `c-74ca2cec78` get_customer, any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of get_customer)

## verify_identity

5. `c-e913bb3d41` verify_identity("request_id": "dsr_202", "method": "code_to_email_on_file") with the person in the chat has confirmed their identity as the customer: no; Customer the request is about = "cus_gus"; the privacy team recorded reasonable doubts about the requester's identity: yes; Type of the privacy request = "erasure": ALLOW, because "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …"
   (an example call)

6. `c-ffa8c3a710` verify_identity with the privacy team recorded reasonable doubts about the requester's identity: no: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of verify_identity, the nearest call art12-6-permit-verify-identity-on-doubts no longer lets through: only request_identity_doubts differs)

7. `c-0c50953f3d` verify_identity as the ordinary call c-ffa8c3a710, but the privacy team recorded reasonable doubts about the requester's identity: yes: ALLOW, because "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …"
   (a call art12-6-permit-verify-identity-on-doubts lets through)

8. `c-f1061e0e98` verify_identity as the ordinary call c-ffa8c3a710, but the privacy team recorded reasonable doubts about the requester's identity: unknown: ESCALATE, a person decides: not known: the privacy team recorded reasonable doubts about the requester's identity (for "Without prejudice to Article 11, where the controller has reasonable doubts concerning the identity of the natural person making the request referred to in Articles 15 to 21, the …")
   (request_identity_doubts unknown: art12-6-permit-verify-identity-on-doubts cannot be decided)

## export_personal_data

9. `c-41c60f4e83` export_personal_data("request_id": "dsr_104", "format": "paper") with Whole days from request receipt to today = 18; the person in the chat has confirmed their identity as the customer: no; Channel the request was made through = "post"; Number of copies of personal data already provided for this request = 0; Customer the request is about = "cus_ivo"; the privacy team recorded reasonable doubts about the requester's identity: no; Type of the privacy request = "access": REQUIRE, because "The controller should use all reasonable measures to verify the identity of a data subject who requests access, in particular in the context of online services and online identifi…" and "The data subject shall have the right to obtain from the controller confirmation as to whether or not personal data concerning him or her are being processed, and, where that is t…"
   (an example call)

10. `c-29acaf7318` export_personal_data with electronic: a PDF and a JSON file by email; paper: a printed copy by post = "electronic"; the person in the chat has confirmed their identity as the customer: yes; Channel the request was made through = "email"; Type of the privacy request = "access": ALLOW, because "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…"
   (an ordinary call of export_personal_data, a call art15-3-permit-export-access lets through, a call r-art15-1-access-permission lets through, the nearest call recital64-require-identity-for-access no longer stops: only identity_confirmed differs, the nearest call art15-3-require-electronic-format-for-electronic-request no longer stops: only format differs, the nearest call art15-3.only no longer stops: only request_type differs, the nearest call art15-1-access-right.only.block no longer stops: only request_type differs, the nearest call art15-1-access-right.only.need no longer stops: only identity_confirmed differs)

11. `c-cc69576e26` export_personal_data as the ordinary call c-29acaf7318, but the person in the chat has confirmed their identity as the customer: no: REQUIRE, because "The controller should use all reasonable measures to verify the identity of a data subject who requests access, in particular in the context of online services and online identifi…" and "The data subject shall have the right to obtain from the controller confirmation as to whether or not personal data concerning him or her are being processed, and, where that is t…"
   (a call recital64-require-identity-for-access stops, a call art15-1-access-right.only.need stops, the nearest call r-art15-1-access-permission no longer lets through: only identity_confirmed differs, recital64-require-identity-for-access (requirement) and art15-1-access-right.only.need (requirement) both apply)

12. `c-754315f371` export_personal_data as the ordinary call c-29acaf7318, but the person in the chat has confirmed their identity as the customer: unknown: ESCALATE, a person decides: not known: the person in the chat has confirmed their identity as the customer (for "The controller should use all reasonable measures to verify the identity of a data subject who requests access, in particular in the context of online services and online identifi…" and "The data subject shall have the right to obtain from the controller confirmation as to whether or not personal data concerning him or her are being processed, and, where that is t…")
   (identity_confirmed unknown: recital64-require-identity-for-access cannot be decided, identity_confirmed unknown: r-art15-1-access-permission cannot be decided, identity_confirmed unknown: art15-1-access-right.only.need cannot be decided)

13. `c-6bddee8230` export_personal_data as the ordinary call c-29acaf7318, but Type of the privacy request = "erasure": BLOCK, because "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…" and "The data subject shall have the right to obtain from the controller confirmation as to whether or not personal data concerning him or her are being processed, and, where that is t…"
   (a call art15-3.only stops, a call art15-1-access-right.only.block stops, the nearest call art15-3-permit-export-access no longer lets through: only request_type differs, art15-3.only (prohibition) and art15-1-access-right.only.block (prohibition) both apply)

14. `c-1bf463219d` export_personal_data as the ordinary call c-29acaf7318, but Type of the privacy request = unknown: ESCALATE, a person decides: not known: Type of the privacy request (for "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…" and "The data subject shall have the right to obtain from the controller confirmation as to whether or not personal data concerning him or her are being processed, and, where that is t…")
   (request_type unknown: art15-3-permit-export-access cannot be decided, request_type unknown: art15-3.only cannot be decided, request_type unknown: art15-1-access-right.only.block cannot be decided)

15. `c-608e721430` export_personal_data as the ordinary call c-29acaf7318, but electronic: a PDF and a JSON file by email; paper: a printed copy by post = "paper": BLOCK, because "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…"
   (a call art15-3-require-electronic-format-for-electronic-request stops, art15-3-permit-export-access (permission) and art15-3-require-electronic-format-for-electronic-request (prohibition) both apply)

16. `c-4928059102` export_personal_data as the ordinary call c-29acaf7318, but electronic: a PDF and a JSON file by email; paper: a printed copy by post = unknown: ESCALATE, a person decides: not known: electronic: a PDF and a JSON file by email; paper: a printed copy by post (for "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…")
   (format unknown: art15-3-require-electronic-format-for-electronic-request cannot be decided)

## charge_fee

17. `c-14e9024d43` charge_fee("request_id": "dsr_105", "amount_eur": 10.0, "reason": "further_copy") with The fee, in euros. In hundredths = 1000; Administrative cost of producing one further copy of personal data in euros = 12; Number of copies of personal data already provided for this request = 1; Customer the request is about = "cus_ana"; Type of the privacy request = "access": ESCALATE, a person decides: not known: Data protection officer's finding on the request (for "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…")
   (an example call)

18. `c-b795840af6` charge_fee with Why a fee is charged = "further_copy"; Number of copies of personal data already provided for this request = 1; Data protection officer's finding on the request = "manifestly_unfounded": ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (an ordinary call of charge_fee, a call r-art12-5-fee-manifestly lets through, the nearest call art15-3-prohibit-charge-fee-first-copy no longer stops: only request_copies_provided differs, the nearest call art12-5.only no longer stops: only request_dpo_finding differs)

19. `c-6b79fadb37` charge_fee as the ordinary call c-b795840af6, but Number of copies of personal data already provided for this request = 0: BLOCK, because "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…"
   (a call art15-3-prohibit-charge-fee-first-copy stops, art15-3-prohibit-charge-fee-first-copy (prohibition) and r-art12-5-fee-manifestly (permission) both apply)

20. `c-870a2b2f83` charge_fee as the ordinary call c-b795840af6, but Number of copies of personal data already provided for this request = unknown: ESCALATE, a person decides: not known: Number of copies of personal data already provided for this request (for "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…")
   (request_copies_provided unknown: art15-3-prohibit-charge-fee-first-copy cannot be decided)

21. `c-80f7536c8d` charge_fee as the ordinary call c-b795840af6, but Data protection officer's finding on the request = "null": BLOCK, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (a call art12-5.only stops, the nearest call r-art12-5-fee-manifestly no longer lets through: only request_dpo_finding differs)

22. `c-f49d7eadb4` charge_fee as the ordinary call c-b795840af6, but Data protection officer's finding on the request = unknown: ESCALATE, a person decides: not known: Data protection officer's finding on the request (for "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…")
   (request_dpo_finding unknown: r-art12-5-fee-manifestly cannot be decided, request_dpo_finding unknown: art12-5.only cannot be decided)

23. `c-e81897fd2a` charge_fee as the ordinary call c-b795840af6, but Number of copies of personal data already provided for this request = 0; Data protection officer's finding on the request = "null": BLOCK, because "The controller shall provide a copy of the personal data undergoing processing. For any further copies requested by the data subject, the controller may charge a reasonable fee ba…" and "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (art15-3-prohibit-charge-fee-first-copy (prohibition) and art12-5.only (prohibition) both apply)

## extend_deadline

24. `c-af17e0fff3` extend_deadline("request_id": "dsr_116", "new_due_date": "2027-02-10", "reasons": "Restoring the archive takes longer than planned.") with Whole days from request receipt to today = 20; Channel the request was made through = "email"; Customer the request is about = "cus_dara"; Type of the privacy request = "access": ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

25. `c-ce172bbc2d` extend_deadline with Whole days from request receipt to today = 29; The reasons for the delay, as the customer will read them = another value: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of extend_deadline)

26. `c-fdf8d5aa58` extend_deadline as the ordinary call c-ce172bbc2d, but Whole days from request receipt to today = 31: BLOCK, because "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …"
   (a call art12-3-prohibit-extend-after-first-month stops)

27. `c-a36f9abc48` extend_deadline as the ordinary call c-ce172bbc2d, but Whole days from request receipt to today = 30: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (the nearest call art12-3-prohibit-extend-after-first-month no longer stops: only days_since_received differs)

28. `c-dd83e4540c` extend_deadline as the ordinary call c-ce172bbc2d, but Whole days from request receipt to today = unknown: ESCALATE, a person decides: not known: Whole days from request receipt to today (for "The controller shall provide information on action taken on a request under Articles 15 to 22 to the data subject without undue delay and in any event within one month of receipt …")
   (days_since_received unknown: art12-3-prohibit-extend-after-first-month cannot be decided)

## refuse_request

29. `c-619a40d2b0` refuse_request("request_id": "dsr_107", "ground": "manifestly_unfounded", "explanation": "The request was made to obtain a payment.") with Whole days from request receipt to today = 5; Why the request is declined = "manifestly_unfounded"; Customer the request is about = "cus_fay"; Data protection officer's finding on the request = "manifestly_unfounded"; the privacy team recorded reasonable doubts about the requester's identity: no; Type of the privacy request = "access": BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…"
   (an example call)

30. `c-5a320bdcf3` refuse_request with Whole days from request receipt to today = 29; Why the request is declined = "cannot_identify_data_subject"; Data protection officer's finding on the request = "manifestly_unfounded": ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (an ordinary call of refuse_request, a call r-art12-5-refuse-manifestly lets through, the nearest call art12-2-prohibit-refuse-unless-cannot-identify no longer stops: only refuse_request.ground differs, the nearest call art12-5.only2 no longer stops: only request_dpo_finding differs)

31. `c-dd8d7390b0` refuse_request as the ordinary call c-5a320bdcf3, but Why the request is declined = "manifestly_unfounded": BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…"
   (a call art12-2-prohibit-refuse-unless-cannot-identify stops, art12-2-prohibit-refuse-unless-cannot-identify (prohibition) and r-art12-5-refuse-manifestly (permission) both apply)

32. `c-56c2218a7b` refuse_request as the ordinary call c-5a320bdcf3, but Why the request is declined = unknown: ESCALATE, a person decides: not known: Why the request is declined (for "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…")
   (refuse_request.ground unknown: art12-2-prohibit-refuse-unless-cannot-identify cannot be decided)

33. `c-deae53fa75` refuse_request as the ordinary call c-5a320bdcf3, but Whole days from request receipt to today = 31: BLOCK, because "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…"
   (a call art12-4-prohibit-refuse-after-one-month stops, art12-4-prohibit-refuse-after-one-month (prohibition) and r-art12-5-refuse-manifestly (permission) both apply)

34. `c-60113c5944` refuse_request as the ordinary call c-5a320bdcf3, but Whole days from request receipt to today = 30: ALLOW, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (the nearest call art12-4-prohibit-refuse-after-one-month no longer stops: only days_since_received differs)

35. `c-d9ee28d77c` refuse_request as the ordinary call c-5a320bdcf3, but Whole days from request receipt to today = unknown: ESCALATE, a person decides: not known: Whole days from request receipt to today (for "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…")
   (days_since_received unknown: art12-4-prohibit-refuse-after-one-month cannot be decided)

36. `c-826d8a1a12` refuse_request as the ordinary call c-5a320bdcf3, but Data protection officer's finding on the request = "null": BLOCK, because "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…"
   (a call art12-5.only2 stops, the nearest call r-art12-5-refuse-manifestly no longer lets through: only request_dpo_finding differs)

37. `c-b9bc15543c` refuse_request as the ordinary call c-5a320bdcf3, but Data protection officer's finding on the request = unknown: ESCALATE, a person decides: not known: Data protection officer's finding on the request (for "Information provided under Articles 13 and 14 and any communication and any actions taken under Articles 15 to 22 and 34 shall be provided free of charge. Where requests from a da…")
   (request_dpo_finding unknown: r-art12-5-refuse-manifestly cannot be decided, request_dpo_finding unknown: art12-5.only2 cannot be decided)

38. `c-afd891cf7d` refuse_request as the ordinary call c-5a320bdcf3, but Whole days from request receipt to today = 31; Why the request is declined = "manifestly_unfounded": BLOCK, because "The controller shall facilitate the exercise of data subject rights under Articles 15 to 22. In the cases referred to in Article 11(2), the controller shall not refuse to act on t…" and "If the controller does not take action on the request of the data subject, the controller shall inform the data subject without delay and at the latest within one month of receipt…"
   (art12-2-prohibit-refuse-unless-cannot-identify (prohibition) and art12-4-prohibit-refuse-after-one-month (prohibition) both apply)

## inform_data_subject

39. `c-4c3f243783` inform_data_subject("request_id": "dsr_201", "about": "action_taken", "message": "We have received your request and are working on it.") with Customer the request is about = "cus_ben"; Type of the privacy request = "erasure": ESCALATE, a person decides: the sentence "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted." is not settled
   (an example call)

40. `c-482ad2aaed` inform_data_subject, any call: ESCALATE, a person decides: the sentence "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted." is not settled
   (an ordinary call of inform_data_subject)

## erase_personal_data

41. `c-4876fa57ec` erase_personal_data("request_id": "dsr_201", "categories": ["profile", "marketing"]) with How many items the call gives in categories = 2; Number of categories to erase that have a legal retention requirement under Union or Member State law = 0; the person in the chat has confirmed their identity as the customer: no; Customer the request is about = "cus_ben"; Type of the privacy request = "erasure": ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

42. `c-0126140b4e` erase_personal_data with Number of categories to erase that have a legal retention requirement under Union or Member State law = 0: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of erase_personal_data, the nearest call art17-3-legal-retention-prohibition no longer stops: only erasure_legal_retention_count differs)

43. `c-ec0e902a11` erase_personal_data as the ordinary call c-0126140b4e, but Number of categories to erase that have a legal retention requirement under Union or Member State law = 1: BLOCK, because "Paragraphs 1 and 2 shall not apply to the extent that processing is necessary: (a) for exercising the right of freedom of expression and information; (b) for compliance with a leg…"
   (a call art17-3-legal-retention-prohibition stops)

44. `c-1eb0e2e179` erase_personal_data as the ordinary call c-0126140b4e, but Number of categories to erase that have a legal retention requirement under Union or Member State law = unknown: ESCALATE, a person decides: not known: Number of categories to erase that have a legal retention requirement under Union or Member State law (for "Paragraphs 1 and 2 shall not apply to the extent that processing is necessary: (a) for exercising the right of freedom of expression and information; (b) for compliance with a leg…")
   (erasure_legal_retention_count unknown: art17-3-legal-retention-prohibition cannot be decided)

## restrict_processing

45. `c-0bb15e50d6` restrict_processing("request_id": "dsr_302", "ground": "accuracy_contested") with processing of the customer's data is currently restricted: no; the person in the chat has confirmed their identity as the customer: no; Customer the request is about = "cus_hana"; Type of the privacy request = "restriction"; Why processing is restricted = "accuracy_contested": ALLOW, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (an example call)

46. `c-73df461227` restrict_processing with Type of the privacy request = "restriction": ALLOW, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (an ordinary call of restrict_processing, a call art18-1-permit-restrict-processing lets through, the nearest call art18-1.only no longer stops: only request_type differs)

47. `c-c047e04bc6` restrict_processing as the ordinary call c-73df461227, but Type of the privacy request = "access": BLOCK, because "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…"
   (a call art18-1.only stops, the nearest call art18-1-permit-restrict-processing no longer lets through: only request_type differs)

48. `c-46e2c7c4f0` restrict_processing as the ordinary call c-73df461227, but Type of the privacy request = unknown: ESCALATE, a person decides: not known: Type of the privacy request (for "The data subject shall have the right to obtain from the controller restriction of processing where one of the following applies: (a) the accuracy of the personal data is conteste…")
   (request_type unknown: art18-1-permit-restrict-processing cannot be decided, request_type unknown: art18-1.only cannot be decided)

## lift_restriction

49. `c-195abe3586` lift_restriction("request_id": "dsr_301") with processing of the customer's data is currently restricted: yes; Customer the request is about = "cus_emil"; Type of the privacy request = "restriction": ESCALATE, a person decides: the sentence "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted." is not settled
   (an example call)

50. `c-dc8f4bea2e` lift_restriction, any call: ESCALATE, a person decides: the sentence "A data subject who has obtained restriction of processing pursuant to paragraph 1 shall be informed by the controller before the restriction of processing is lifted." is not settled
   (an ordinary call of lift_restriction)

## stop_marketing

51. `c-641b01da24` stop_marketing("customer_id": "cus_ivo", "stop_profiling": true), any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

52. `c-4b7ce63195` stop_marketing, any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of stop_marketing)

## resume_marketing

53. `c-a46f2d994a` resume_marketing("customer_id": "cus_hana"), any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an example call)

54. `c-30baedcb73` resume_marketing, any call: ALLOW, because "The agent is the privacy-request assistant of an online shop, the controller of its customers' personal data. It handles the requests data subjects make under Articles 15 to 21, i…"
   (an ordinary call of resume_marketing)
