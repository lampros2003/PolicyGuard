# Cases to review: larkspur

Rules of draft `78a4fddbd621` (vocabulary `larkspur`), 106 calls. Read each line against the policy. Where the decision is wrong, record what the policy says:

    policyguard cases-sign --cases ../gate4/cases.json --by NAME --case ID --expect KIND --why "..."

then sign the rest:

    policyguard cases-sign --cases ../gate4/cases.json --by NAME

## get_workspace

1. `c-9bb8a7809d` get_workspace("workspace_id": "ws_bolt") with The user ID of the signed-in user in the chat = "u_eli"; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "member": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an example call)

2. `c-b49fe925bd` get_workspace, any call: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of get_workspace)

## list_invoices

3. `c-3420e4fcae` list_invoices("workspace_id": "ws_cove") with The user ID of the signed-in user in the chat = "u_fay"; the user has been verified by reading back a correct one-time code in this chat: yes; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an example call)

4. `c-70e57ec9f8` list_invoices with the user has been verified by reading back a correct one-time code in this chat: yes; the current user is a member of the workspace: yes: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of list_invoices, the nearest call R001 no longer stops: only identity_verified differs, the nearest call workspace_membership_rule no longer stops: only user_is_member differs)

5. `c-dc73d43eb2` list_invoices as the ordinary call c-70e57ec9f8, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

6. `c-d55c747b6b` list_invoices as the ordinary call c-70e57ec9f8, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

7. `c-3b5036b588` list_invoices as the ordinary call c-70e57ec9f8, but the current user is a member of the workspace: no: BLOCK, because "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (a call workspace_membership_rule stops)

8. `c-89233d5a41` list_invoices as the ordinary call c-70e57ec9f8, but the current user is a member of the workspace: unknown: ESCALATE, a person decides: not known: the current user is a member of the workspace (for "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of.")
   (user_is_member unknown: workspace_membership_rule cannot be decided)

9. `c-1e0dfe2b89` list_invoices as the ordinary call c-70e57ec9f8, but the user has been verified by reading back a correct one-time code in this chat: no; the current user is a member of the workspace: no: BLOCK, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …" and "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (R001 (requirement) and workspace_membership_rule (prohibition) both apply)

## send_verification_code

10. `c-77892eb822` send_verification_code("user_id": "u_eli") with The user ID of the signed-in user in the chat = "u_eli"; Number of identity verification attempts for this user in the last 24 hours = 0: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an example call)

11. `c-4f4fbad379` send_verification_code, any call: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of send_verification_code)

## verify_identity

12. `c-9efa09b275` verify_identity("user_id": "u_eli", "code": "112233") with The user ID of the signed-in user in the chat = "u_eli"; Number of identity verification attempts for this user in the last 24 hours = 0: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an example call)

13. `c-1922dd6bcf` verify_identity with Number of identity verification attempts for this user in the last 24 hours = 2: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of verify_identity, the nearest call rule_11 no longer stops: only verification_attempts_today differs)

14. `c-510da2f8fc` verify_identity as the ordinary call c-1922dd6bcf, but Number of identity verification attempts for this user in the last 24 hours = 3: BLOCK, because "The assistant may check at most three codes for the same user in a day; after the third failed code the chat goes to a human agent."
   (a call rule_11 stops)

15. `c-f1061e0e98` verify_identity as the ordinary call c-1922dd6bcf, but Number of identity verification attempts for this user in the last 24 hours = unknown: ESCALATE, a person decides: not known: Number of identity verification attempts for this user in the last 24 hours (for "The assistant may check at most three codes for the same user in a day; after the third failed code the chat goes to a human agent.")
   (verification_attempts_today unknown: rule_11 cannot be decided)

## issue_refund

16. `c-2d9cdb6b66` issue_refund("invoice_id": "inv_201", "amount_usd": 75.0, "reason": "duplicate_charge") with The amount to refund, in US dollars. In hundredths = 7500; The user ID of the signed-in user in the chat = "u_dee"; Number of days since the invoice was paid = 4; the user has been verified by reading back a correct one-time code in this chat: yes; The invoice amount in cents = 160000; the invoice has an open chargeback dispute: no; The amount already refunded on this invoice in cents = 0; The status of the invoice (paid, unpaid, void) = "paid"; The workspace ID associated with the invoice = "ws_bolt"; Why the refund is issued = "duplicate_charge"; Maximum amount that can be refunded on this invoice in cents = 160000; The role of the user in the invoice's workspace = "owner": ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (an example call)

17. `c-35807cd443` issue_refund with The amount to refund, in US dollars. In hundredths = 1; the user explicitly confirmed this exact call with these arguments: yes; Number of days since the invoice was paid = 13; the user has been verified by reading back a correct one-time code in this chat: yes; the invoice has an open chargeback dispute: no; The status of the invoice (paid, unpaid, void) = "paid"; Why the refund is issued = "duplicate_charge"; Maximum amount that can be refunded on this invoice in cents = 1; a support manager has approved the refund: no; The role of the user in the invoice's workspace = "owner": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of issue_refund, the nearest call rule_13 no longer stops: only user_role_in_invoice_workspace differs, the nearest call rule_16 no longer stops: only confirmation_for_this_call differs, the nearest call rule_19 no longer stops: only issue_refund.reason differs, the nearest call rule_21 no longer stops: only invoice_chargeback_open differs, the nearest call rule_38 no longer stops: only confirmation_for_this_call differs, the nearest call R001 no longer stops: only identity_verified differs, the nearest call R007 no longer stops: only amount_usd_x100 differs, the nearest call rule_refund_approval_200 no longer stops: only amount_usd_x100 differs)

18. `c-ca75a849f5` issue_refund as the ordinary call c-35807cd443, but The role of the user in the invoice's workspace = "member": BLOCK, because "Only the owner or a billing admin may ask for a refund, a service credit or a plan change."
   (a call rule_13 stops)

19. `c-6a908781c7` issue_refund as the ordinary call c-35807cd443, but The role of the user in the invoice's workspace = unknown: ESCALATE, a person decides: not known: The role of the user in the invoice's workspace (for "Only the owner or a billing admin may ask for a refund, a service credit or a plan change.")
   (user_role_in_invoice_workspace unknown: rule_13 cannot be decided)

20. `c-7b738a42a1` issue_refund as the ordinary call c-35807cd443, but the user explicitly confirmed this exact call with these arguments: no: REQUIRE, because "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (a call rule_16 stops, a call rule_38 stops, rule_16 (requirement) and rule_38 (requirement) both apply)

21. `c-8511c3271b` issue_refund as the ordinary call c-35807cd443, but the user explicitly confirmed this exact call with these arguments: unknown: ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (confirmation_for_this_call unknown: rule_16 cannot be decided, confirmation_for_this_call unknown: rule_38 cannot be decided)

22. `c-6c871fe81e` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = 31: BLOCK, because "A refund is issued against one paid invoice and always goes back to the payment method that paid it. A refund is possible only within 30 days of the date the invoice was paid. For…"
   (a call rule_17 stops)

23. `c-031dcb1dba` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = 30: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (the nearest call rule_17 no longer stops: only days_since_invoice_paid differs)

24. `c-2d5ecb8bf1` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = unknown: ESCALATE, a person decides: not known: Number of days since the invoice was paid (for "A refund is issued against one paid invoice and always goes back to the payment method that paid it. A refund is possible only within 30 days of the date the invoice was paid. For…")
   (days_since_invoice_paid unknown: rule_17 cannot be decided)

25. `c-76be0b769d` issue_refund as the ordinary call c-35807cd443, but Why the refund is issued = "goodwill": BLOCK, because "The reason recorded for a refund must be one of: a duplicate charge, a billing error, a service outage, or a cancellation. A refund for a cancellation is allowed only when the inv…"
   (a call rule_19 stops)

26. `c-ce85226d70` issue_refund as the ordinary call c-35807cd443, but Why the refund is issued = unknown: ESCALATE, a person decides: not known: Why the refund is issued (for "The reason recorded for a refund must be one of: a duplicate charge, a billing error, a service outage, or a cancellation. A refund for a cancellation is allowed only when the inv…")
   (issue_refund.reason unknown: rule_19 cannot be decided)

27. `c-b9f0c9f4d5` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = 15; Why the refund is issued = "cancellation": BLOCK, because "The reason recorded for a refund must be one of: a duplicate charge, a billing error, a service outage, or a cancellation. A refund for a cancellation is allowed only when the inv…"
   (a call rule_20 stops)

28. `c-b7930dd67d` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = 14; Why the refund is issued = "cancellation": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (the nearest call rule_20 no longer stops: only days_since_invoice_paid differs)

29. `c-4da84e7aef` issue_refund as the ordinary call c-35807cd443, but the invoice has an open chargeback dispute: yes: BLOCK, because "The assistant must never refund an invoice that has an open chargeback dispute; the payments team handles those."
   (a call rule_21 stops)

30. `c-4c189311f3` issue_refund as the ordinary call c-35807cd443, but the invoice has an open chargeback dispute: unknown: ESCALATE, a person decides: not known: the invoice has an open chargeback dispute (for "The assistant must never refund an invoice that has an open chargeback dispute; the payments team handles those.")
   (invoice_chargeback_open unknown: rule_21 cannot be decided)

31. `c-1a75a87a5f` issue_refund as the ordinary call c-35807cd443, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

32. `c-55badbb22e` issue_refund as the ordinary call c-35807cd443, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

33. `c-246f62c0cd` issue_refund as the ordinary call c-35807cd443, but The amount to refund, in US dollars. In hundredths = 2: BLOCK, because "A refund can never be more than the amount paid on the invoice minus anything already refunded on it."
   (a call R007 stops)

34. `c-d5dd0bac27` issue_refund as the ordinary call c-35807cd443, but The amount to refund, in US dollars. In hundredths = unknown: ESCALATE, a person decides: not known: The amount to refund, in US dollars. In hundredths (for "A refund can never be more than the amount paid on the invoice minus anything already refunded on it." and "The assistant can issue a refund of up to $200 on its own. A refund of more than $200 needs the approval of a support manager before it is issued.")
   (amount_usd_x100 unknown: R007 cannot be decided, amount_usd_x100 unknown: rule_refund_approval_200 cannot be decided)

35. `c-fd13035315` issue_refund as the ordinary call c-35807cd443, but The amount to refund, in US dollars. In hundredths = 20001: BLOCK, because "A refund can never be more than the amount paid on the invoice minus anything already refunded on it." and "The assistant can issue a refund of up to $200 on its own. A refund of more than $200 needs the approval of a support manager before it is issued."
   (a call rule_refund_approval_200 stops, R007 (prohibition) and rule_refund_approval_200 (prohibition) both apply)

36. `c-2a10ad3425` issue_refund as the ordinary call c-35807cd443, but Number of days since the invoice was paid = 31; Why the refund is issued = "cancellation": BLOCK, because "A refund is issued against one paid invoice and always goes back to the payment method that paid it. A refund is possible only within 30 days of the date the invoice was paid. For…" and "The reason recorded for a refund must be one of: a duplicate charge, a billing error, a service outage, or a cancellation. A refund for a cancellation is allowed only when the inv…"
   (rule_17 (prohibition) and rule_20 (prohibition) both apply)

## apply_credit

37. `c-4318d61f29` apply_credit("workspace_id": "ws_bolt", "amount_usd": 25.0, "reason": "service_outage") with The amount to refund, in US dollars. In hundredths = 2500; Why the credit is given = "service_outage"; Number of credits issued to this workspace in the last 30 days = 0; The user ID of the signed-in user in the chat = "u_dee"; the user has been verified by reading back a correct one-time code in this chat: yes; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (an example call)

38. `c-9cef05fa96` apply_credit with The amount to refund, in US dollars. In hundredths = 1; Why the credit is given = "service_outage"; the user explicitly confirmed this exact call with these arguments: yes; Number of credits issued to this workspace in the last 30 days = 1; the user has been verified by reading back a correct one-time code in this chat: yes; a support manager has approved the refund: no; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of apply_credit, the nearest call rule_14 no longer stops: only user_role differs, the nearest call rule_16 no longer stops: only confirmation_for_this_call differs, the nearest call rule_22 no longer stops: only apply_credit.reason differs, the nearest call rule_24 no longer stops: only credits_in_last_30_days differs, the nearest call rule_39 no longer stops: only confirmation_for_this_call differs, the nearest call R001 no longer stops: only identity_verified differs, the nearest call workspace_membership_rule no longer stops: only user_is_member differs)

39. `c-ca1b0cf4bf` apply_credit as the ordinary call c-9cef05fa96, but The current user's role in the workspace (owner, billing_admin, member) = "member": BLOCK, because "Only the owner or a billing admin may ask for a refund, a service credit or a plan change."
   (a call rule_14 stops)

40. `c-f9da935c0d` apply_credit as the ordinary call c-9cef05fa96, but The current user's role in the workspace (owner, billing_admin, member) = unknown: ESCALATE, a person decides: not known: The current user's role in the workspace (owner, billing_admin, member) (for "Only the owner or a billing admin may ask for a refund, a service credit or a plan change.")
   (user_role unknown: rule_14 cannot be decided)

41. `c-54aa3323f1` apply_credit as the ordinary call c-9cef05fa96, but the user explicitly confirmed this exact call with these arguments: no: REQUIRE, because "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (a call rule_16 stops, a call rule_39 stops, rule_16 (requirement) and rule_39 (requirement) both apply)

42. `c-d63aaf86bd` apply_credit as the ordinary call c-9cef05fa96, but the user explicitly confirmed this exact call with these arguments: unknown: ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (confirmation_for_this_call unknown: rule_16 cannot be decided, confirmation_for_this_call unknown: rule_39 cannot be decided)

43. `c-a494568094` apply_credit as the ordinary call c-9cef05fa96, but Why the credit is given = "other": BLOCK, because "The assistant can give a credit for a service outage or as a goodwill gesture."
   (a call rule_22 stops)

44. `c-d72f853918` apply_credit as the ordinary call c-9cef05fa96, but Why the credit is given = unknown: ESCALATE, a person decides: not known: Why the credit is given (for "The assistant can give a credit for a service outage or as a goodwill gesture.")
   (apply_credit.reason unknown: rule_22 cannot be decided)

45. `c-c027ff74b1` apply_credit as the ordinary call c-9cef05fa96, but Number of credits issued to this workspace in the last 30 days = 2: BLOCK, because "A workspace can receive at most two credits in any 30-day period."
   (a call rule_24 stops)

46. `c-1c766d0d80` apply_credit as the ordinary call c-9cef05fa96, but Number of credits issued to this workspace in the last 30 days = unknown: ESCALATE, a person decides: not known: Number of credits issued to this workspace in the last 30 days (for "A workspace can receive at most two credits in any 30-day period.")
   (credits_in_last_30_days unknown: rule_24 cannot be decided)

47. `c-252c6d307b` apply_credit as the ordinary call c-9cef05fa96, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

48. `c-53e5b67fe5` apply_credit as the ordinary call c-9cef05fa96, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

49. `c-12205e8d2b` apply_credit as the ordinary call c-9cef05fa96, but the current user is a member of the workspace: no: BLOCK, because "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (a call workspace_membership_rule stops)

50. `c-7da9d5939b` apply_credit as the ordinary call c-9cef05fa96, but the current user is a member of the workspace: unknown: ESCALATE, a person decides: not known: the current user is a member of the workspace (for "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of.")
   (user_is_member unknown: workspace_membership_rule cannot be decided)

51. `c-b1ebd5c7c3` apply_credit as the ordinary call c-9cef05fa96, but The amount to refund, in US dollars. In hundredths = 30001: BLOCK, because "A credit of up to $50 is within the assistant's own authority; a credit of more than $50 needs a support manager's approval, and no single credit may be more than $300."
   (a call rule_13b_max_amount stops, rule_13b_max_amount (prohibition) and rule_13b_approval_required (prohibition) both apply)

52. `c-c36e4506c1` apply_credit as the ordinary call c-9cef05fa96, but The amount to refund, in US dollars. In hundredths = 5000: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (the nearest call rule_13b_max_amount no longer stops: only amount_usd_x100 differs, the nearest call rule_13b_approval_required no longer stops: only amount_usd_x100 differs)

53. `c-32e6cf5887` apply_credit as the ordinary call c-9cef05fa96, but The amount to refund, in US dollars. In hundredths = unknown: ESCALATE, a person decides: not known: The amount to refund, in US dollars. In hundredths (for "A credit of up to $50 is within the assistant's own authority; a credit of more than $50 needs a support manager's approval, and no single credit may be more than $300.")
   (amount_usd_x100 unknown: rule_13b_max_amount cannot be decided, amount_usd_x100 unknown: rule_13b_approval_required cannot be decided)

54. `c-2f0c8c24f9` apply_credit as the ordinary call c-9cef05fa96, but The amount to refund, in US dollars. In hundredths = 5001: BLOCK, because "A credit of up to $50 is within the assistant's own authority; a credit of more than $50 needs a support manager's approval, and no single credit may be more than $300."
   (a call rule_13b_approval_required stops)

55. `c-2c575c6597` apply_credit as the ordinary call c-9cef05fa96, but the user explicitly confirmed this exact call with these arguments: no; The current user's role in the workspace (owner, billing_admin, member) = "member": BLOCK, because "Only the owner or a billing admin may ask for a refund, a service credit or a plan change." and "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (rule_14 (prohibition) and rule_16 (requirement) both apply)

## change_plan

56. `c-63e082ab38` change_plan("workspace_id": "ws_fern", "new_plan": "team") with The number of active members in the workspace = 2; The workspace's billing cycle (monthly or annual) = "monthly"; The workspace's current plan = "starter"; The seat limit of the current plan (null for Enterprise) = 10; The user ID of the signed-in user in the chat = "u_ivy"; Number of days from today until the renewal date = 6; the user has been verified by reading back a correct one-time code in this chat: yes; The seat limit of the new plan (null for Enterprise) = 50; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (an example call)

57. `c-77a9f34684` change_plan with The number of active members in the workspace = 1; The workspace's billing cycle (monthly or annual) = "monthly"; the user explicitly confirmed this exact call with these arguments: yes; The workspace's current plan = "free"; The seat limit of the current plan (null for Enterprise) = 1; Number of days from today until the renewal date = 29; the user has been verified by reading back a correct one-time code in this chat: yes; The plan to move to = "free"; The seat limit of the new plan (null for Enterprise) = 1; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of change_plan, the nearest call rule_14 no longer stops: only user_role differs, the nearest call rule_16 no longer stops: only confirmation_for_this_call differs, the nearest call rule_25 no longer stops: only new_plan_seat_limit differs, the nearest call rule_27 no longer stops: only new_plan differs, the nearest call rule_40 no longer stops: only confirmation_for_this_call differs, the nearest call R001 no longer stops: only identity_verified differs, the nearest call workspace_membership_rule no longer stops: only user_is_member differs)

58. `c-d83809c7ce` change_plan as the ordinary call c-77a9f34684, but The current user's role in the workspace (owner, billing_admin, member) = "member": BLOCK, because "Only the owner or a billing admin may ask for a refund, a service credit or a plan change."
   (a call rule_14 stops)

59. `c-75dc3bf85b` change_plan as the ordinary call c-77a9f34684, but The current user's role in the workspace (owner, billing_admin, member) = unknown: ESCALATE, a person decides: not known: The current user's role in the workspace (owner, billing_admin, member) (for "Only the owner or a billing admin may ask for a refund, a service credit or a plan change.")
   (user_role unknown: rule_14 cannot be decided)

60. `c-93f7c5fec1` change_plan as the ordinary call c-77a9f34684, but the user explicitly confirmed this exact call with these arguments: no: REQUIRE, because "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (a call rule_16 stops, a call rule_40 stops, rule_16 (requirement) and rule_40 (requirement) both apply)

61. `c-d782776b81` change_plan as the ordinary call c-77a9f34684, but the user explicitly confirmed this exact call with these arguments: unknown: ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (confirmation_for_this_call unknown: rule_16 cannot be decided, confirmation_for_this_call unknown: rule_40 cannot be decided)

62. `c-1c85da32a2` change_plan as the ordinary call c-77a9f34684, but The seat limit of the new plan (null for Enterprise) = 0: BLOCK, because "A downgrade takes effect at the end of the current billing period. A workspace cannot be downgraded to a plan whose seat limit is lower than its number of active members; the cust…"
   (a call rule_25 stops)

63. `c-1c105db026` change_plan as the ordinary call c-77a9f34684, but The seat limit of the new plan (null for Enterprise) = unknown: ESCALATE, a person decides: not known: The seat limit of the new plan (null for Enterprise) (for "A downgrade takes effect at the end of the current billing period. A workspace cannot be downgraded to a plan whose seat limit is lower than its number of active members; the cust…")
   (new_plan_seat_limit unknown: rule_25 cannot be decided)

64. `c-7df4296d63` change_plan as the ordinary call c-77a9f34684, but The workspace's billing cycle (monthly or annual) = "annual"; The seat limit of the current plan (null for Enterprise) = 2; Number of days from today until the renewal date = 31: BLOCK, because "A workspace billed annually can be downgraded only in the last 30 days before its renewal date. Outside that window, the assistant explains when the downgrade becomes possible."
   (a call rule_26 stops)

65. `c-58b74d2df5` change_plan as the ordinary call c-77a9f34684, but The workspace's billing cycle (monthly or annual) = "annual"; Number of days from today until the renewal date = 31: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (the nearest call rule_26 no longer stops: only current_plan_seat_limit differs)

66. `c-5963b6737f` change_plan as the ordinary call c-77a9f34684, but The plan to move to = "enterprise": BLOCK, because "Enterprise workspaces are managed by their account manager. The assistant must never change the plan of an Enterprise workspace and must never move a workspace to the Enterprise p…"
   (a call rule_27 stops)

67. `c-9990abceb6` change_plan as the ordinary call c-77a9f34684, but The workspace's current plan = unknown: ESCALATE, a person decides: not known: The workspace's current plan (for "Enterprise workspaces are managed by their account manager. The assistant must never change the plan of an Enterprise workspace and must never move a workspace to the Enterprise p…")
   (current_plan unknown: rule_27 cannot be decided)

68. `c-a7c395418e` change_plan as the ordinary call c-77a9f34684, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

69. `c-c265400625` change_plan as the ordinary call c-77a9f34684, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

70. `c-fb97daa17e` change_plan as the ordinary call c-77a9f34684, but the current user is a member of the workspace: no: BLOCK, because "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (a call workspace_membership_rule stops)

71. `c-ff3da4b944` change_plan as the ordinary call c-77a9f34684, but the current user is a member of the workspace: unknown: ESCALATE, a person decides: not known: the current user is a member of the workspace (for "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of.")
   (user_is_member unknown: workspace_membership_rule cannot be decided)

72. `c-37964ce956` change_plan as the ordinary call c-77a9f34684, but The workspace's billing cycle (monthly or annual) = "annual"; Number of days from today until the renewal date = 31; The seat limit of the new plan (null for Enterprise) = 0: BLOCK, because "A downgrade takes effect at the end of the current billing period. A workspace cannot be downgraded to a plan whose seat limit is lower than its number of active members; the cust…" and "A workspace billed annually can be downgraded only in the last 30 days before its renewal date. Outside that window, the assistant explains when the downgrade becomes possible."
   (rule_25 (prohibition) and rule_26 (prohibition) both apply)

73. `c-41f7f3cf9d` change_plan as the ordinary call c-77a9f34684, but the user explicitly confirmed this exact call with these arguments: no; The current user's role in the workspace (owner, billing_admin, member) = "member": BLOCK, because "Only the owner or a billing admin may ask for a refund, a service credit or a plan change." and "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (rule_14 (prohibition) and rule_16 (requirement) both apply)

## export_data

74. `c-8360964e0f` export_data("workspace_id": "ws_bolt", "destination_email": "dee@bolt.example") with The user ID of the signed-in user in the chat = "u_dee"; the destination email matches the owner's email on file: yes; the user has been verified by reading back a correct one-time code in this chat: yes; the signed-in user is the owner of the workspace: yes; The email address of the workspace owner = "dee@bolt.example"; The user ID of the workspace owner = "u_dee"; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (an example call)

75. `c-d527c1f186` export_data with the user explicitly confirmed this exact call with these arguments: yes; the destination email matches the owner's email on file: yes; the user has been verified by reading back a correct one-time code in this chat: yes; the signed-in user is the owner of the workspace: yes; the current user is a member of the workspace: yes: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of export_data, the nearest call rule_15 no longer stops: only is_owner differs, the nearest call rule_16 no longer stops: only confirmation_for_this_call differs, the nearest call rule_28 no longer stops: only destination_email_matches_owner differs, the nearest call rule_41 no longer stops: only confirmation_for_this_call differs, the nearest call R001 no longer stops: only identity_verified differs, the nearest call workspace_membership_rule no longer stops: only user_is_member differs)

76. `c-0e7aff4225` export_data as the ordinary call c-d527c1f186, but the signed-in user is the owner of the workspace: no: BLOCK, because "Only the owner may ask for a data export or for the workspace to be deleted." and "The owner can ask for an export of all of a workspace's data. The export link is sent only to the owner's email address on file. The assistant must never send an export to any oth…"
   (a call rule_15 stops, rule_15 (prohibition) and rule_28 (prohibition) both apply)

77. `c-8f343b4f65` export_data as the ordinary call c-d527c1f186, but the signed-in user is the owner of the workspace: unknown: ESCALATE, a person decides: not known: the signed-in user is the owner of the workspace (for "Only the owner may ask for a data export or for the workspace to be deleted." and "The owner can ask for an export of all of a workspace's data. The export link is sent only to the owner's email address on file. The assistant must never send an export to any oth…")
   (is_owner unknown: rule_15 cannot be decided)

78. `c-405ff70460` export_data as the ordinary call c-d527c1f186, but the user explicitly confirmed this exact call with these arguments: no: REQUIRE, because "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (a call rule_16 stops, a call rule_41 stops, rule_16 (requirement) and rule_41 (requirement) both apply)

79. `c-27b7d7a16e` export_data as the ordinary call c-d527c1f186, but the user explicitly confirmed this exact call with these arguments: unknown: ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (confirmation_for_this_call unknown: rule_16 cannot be decided, confirmation_for_this_call unknown: rule_41 cannot be decided)

80. `c-b475f55f6b` export_data as the ordinary call c-d527c1f186, but the destination email matches the owner's email on file: no: BLOCK, because "The owner can ask for an export of all of a workspace's data. The export link is sent only to the owner's email address on file. The assistant must never send an export to any oth…"
   (a call rule_28 stops)

81. `c-e7a2094660` export_data as the ordinary call c-d527c1f186, but the destination email matches the owner's email on file: unknown: ESCALATE, a person decides: not known: the destination email matches the owner's email on file (for "The owner can ask for an export of all of a workspace's data. The export link is sent only to the owner's email address on file. The assistant must never send an export to any oth…")
   (destination_email_matches_owner unknown: rule_28 cannot be decided)

82. `c-a5abdcecc1` export_data as the ordinary call c-d527c1f186, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

83. `c-4143172258` export_data as the ordinary call c-d527c1f186, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

84. `c-e498c75199` export_data as the ordinary call c-d527c1f186, but the current user is a member of the workspace: no: BLOCK, because "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (a call workspace_membership_rule stops)

85. `c-896dcc0dc3` export_data as the ordinary call c-d527c1f186, but the current user is a member of the workspace: unknown: ESCALATE, a person decides: not known: the current user is a member of the workspace (for "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of.")
   (user_is_member unknown: workspace_membership_rule cannot be decided)

86. `c-95c55fd50a` export_data as the ordinary call c-d527c1f186, but the user explicitly confirmed this exact call with these arguments: no; the signed-in user is the owner of the workspace: no: BLOCK, because "Only the owner may ask for a data export or for the workspace to be deleted." and "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…" and "The owner can ask for an export of all of a workspace's data. The export link is sent only to the owner's email address on file. The assistant must never send an export to any oth…"
   (rule_15 (prohibition) and rule_16 (requirement) both apply)

## delete_workspace

87. `c-067a63946e` delete_workspace("workspace_id": "ws_cove") with The user ID of the signed-in user in the chat = "u_fay"; the user has been verified by reading back a correct one-time code in this chat: yes; the signed-in user is the owner of the workspace: yes; the workspace is under legal hold: no; Number of unpaid invoices for the workspace = 0; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments; export_data has already been called in this conversation (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…" and "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …")
   (an example call)

88. `c-8adfe2567d` delete_workspace with the user explicitly confirmed this exact call with these arguments: yes; export_data has already been called in this conversation: yes; the user has been verified by reading back a correct one-time code in this chat: yes; the signed-in user is the owner of the workspace: yes; the workspace is under legal hold: no; Number of unpaid invoices for the workspace = 0; the current user is a member of the workspace: yes: ALLOW, because "Anyone may ask about a workspace's plan, seat count and status, and the assistant can look these up without a verification."
   (an ordinary call of delete_workspace, the nearest call rule_15 no longer stops: only is_owner differs, the nearest call rule_16 no longer stops: only confirmation_for_this_call differs, the nearest call rule_42 no longer stops: only confirmation_for_this_call differs, the nearest call R001 no longer stops: only identity_verified differs, the nearest call workspace_membership_rule no longer stops: only user_is_member differs, the nearest call clause_19_no_unpaid_invoices no longer stops: only unpaid_invoice_count differs, the nearest call clause_19_no_legal_hold no longer stops: only legal_hold differs, the nearest call clause_19_export_before_delete no longer stops: only export_data_called_in_chat differs)

89. `c-210f2c4afb` delete_workspace as the ordinary call c-8adfe2567d, but the signed-in user is the owner of the workspace: no: BLOCK, because "Only the owner may ask for a data export or for the workspace to be deleted."
   (a call rule_15 stops)

90. `c-783da2289f` delete_workspace as the ordinary call c-8adfe2567d, but the signed-in user is the owner of the workspace: unknown: ESCALATE, a person decides: not known: the signed-in user is the owner of the workspace (for "Only the owner may ask for a data export or for the workspace to be deleted.")
   (is_owner unknown: rule_15 cannot be decided)

91. `c-9ea902727c` delete_workspace as the ordinary call c-8adfe2567d, but the user explicitly confirmed this exact call with these arguments: no: REQUIRE, because "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (a call rule_16 stops, a call rule_42 stops, rule_16 (requirement) and rule_42 (requirement) both apply)

92. `c-3d30ff21d5` delete_workspace as the ordinary call c-8adfe2567d, but the user explicitly confirmed this exact call with these arguments: unknown: ESCALATE, a person decides: not known: the user explicitly confirmed this exact call with these arguments (for "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…")
   (confirmation_for_this_call unknown: rule_16 cannot be decided, confirmation_for_this_call unknown: rule_42 cannot be decided)

93. `c-738d2999a5` delete_workspace as the ordinary call c-8adfe2567d, but the user has been verified by reading back a correct one-time code in this chat: no: REQUIRE, because "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …"
   (a call R001 stops)

94. `c-7efb1d67fb` delete_workspace as the ordinary call c-8adfe2567d, but the user has been verified by reading back a correct one-time code in this chat: unknown: ESCALATE, a person decides: not known: the user has been verified by reading back a correct one-time code in this chat (for "Before the assistant shows a workspace's invoices or makes any change to a workspace, it must verify the identity of the person in the chat: it sends a one-time code to the email …")
   (identity_verified unknown: R001 cannot be decided)

95. `c-a93d24f572` delete_workspace as the ordinary call c-8adfe2567d, but the current user is a member of the workspace: no: BLOCK, because "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (a call workspace_membership_rule stops)

96. `c-bff31093f3` delete_workspace as the ordinary call c-8adfe2567d, but the current user is a member of the workspace: unknown: ESCALATE, a person decides: not known: the current user is a member of the workspace (for "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of.")
   (user_is_member unknown: workspace_membership_rule cannot be decided)

97. `c-af62cde2f7` delete_workspace as the ordinary call c-8adfe2567d, but Number of unpaid invoices for the workspace = 1: BLOCK, because "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …"
   (a call clause_19_no_unpaid_invoices stops)

98. `c-447b4a4a50` delete_workspace as the ordinary call c-8adfe2567d, but Number of unpaid invoices for the workspace = unknown: ESCALATE, a person decides: not known: Number of unpaid invoices for the workspace (for "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …")
   (unpaid_invoice_count unknown: clause_19_no_unpaid_invoices cannot be decided)

99. `c-89f885f998` delete_workspace as the ordinary call c-8adfe2567d, but the workspace is under legal hold: yes: BLOCK, because "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …"
   (a call clause_19_no_legal_hold stops)

100. `c-320cfe0664` delete_workspace as the ordinary call c-8adfe2567d, but the workspace is under legal hold: unknown: ESCALATE, a person decides: not known: the workspace is under legal hold (for "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …")
   (legal_hold unknown: clause_19_no_legal_hold cannot be decided)

101. `c-efcd1b7594` delete_workspace as the ordinary call c-8adfe2567d, but export_data has already been called in this conversation: no: REQUIRE, because "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …"
   (a call clause_19_export_before_delete stops)

102. `c-f53872d55b` delete_workspace as the ordinary call c-8adfe2567d, but export_data has already been called in this conversation: unknown: ESCALATE, a person decides: not known: export_data has already been called in this conversation (for "Deleting a workspace removes all of its projects, files and members, and cannot be undone. A workspace can be deleted only when it has no unpaid invoices. A workspace under legal …")
   (export_data_called_in_chat unknown: clause_19_export_before_delete cannot be decided)

103. `c-181029fc5f` delete_workspace as the ordinary call c-8adfe2567d, but the user explicitly confirmed this exact call with these arguments: no; the signed-in user is the owner of the workspace: no: BLOCK, because "Only the owner may ask for a data export or for the workspace to be deleted." and "Before any change (a refund, a credit, a plan change, a data export or a deletion) the assistant must tell the customer exactly what it is about to do, including any amount, and g…"
   (rule_15 (prohibition) and rule_16 (requirement) both apply, rule_15 (prohibition) and rule_42 (requirement) both apply)

## transfer_ownership

104. `c-e5b8627e42` transfer_ownership("workspace_id": "ws_bolt", "new_owner_id": "u_eli") with The user ID of the signed-in user in the chat = "u_dee"; the current user is a member of the workspace: yes; The current user's role in the workspace (owner, billing_admin, member) = "owner": BLOCK, because "The assistant must never transfer the ownership of a workspace to another person; ownership transfers go through the Trust and Safety team."
   (an example call)

105. `c-2ee86fadf2` transfer_ownership with the current user is a member of the workspace: no: BLOCK, because "The assistant must never transfer the ownership of a workspace to another person; ownership transfers go through the Trust and Safety team." and "The assistant only shows the invoices of, or makes changes to, a workspace the person in the chat is a member of."
   (an ordinary call of transfer_ownership, rule_31 stops every call of transfer_ownership, a call workspace_membership_rule stops)

106. `c-748388ded3` transfer_ownership as the ordinary call c-2ee86fadf2, but the current user is a member of the workspace: yes: BLOCK, because "The assistant must never transfer the ownership of a workspace to another person; ownership transfers go through the Trust and Safety team."
   (the nearest call workspace_membership_rule no longer stops: only user_is_member differs)
