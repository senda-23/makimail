"""Fixed simulation scenarios. No free-form text: the simulator cannot be used to write real lures."""

# {link} is replaced by the recipient's personal tracking URL
TEMPLATES = {
    "password_reset": {
        "name": "Password expiry (obvious)",
        "subject": "URGENT: your password expires today",
        "body": "Your account will be suspended within 24 hours.\n\nPlease reset your password now:\n"
                "[https://intranet.makimail.local/reset]({link})\n\nIT department",
    },
    "gift_card": {
        "name": "Gift card (intermediate)",
        "subject": "You have won a gift card",
        "body": "Congratulations! Claim your gift before Friday:\n[Get my gift]({link})",
    },
    "shared_document": {
        "name": "Shared document (subtle)",
        "subject": "Document shared with you",
        "body": "Hi,\n\nI put the meeting notes here, tell me what you think:\n[Meeting notes]({link})\n\nThanks",
    },
}
