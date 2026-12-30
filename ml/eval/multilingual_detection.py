"""Scam detection on Hindi, Tamil, Hinglish and Tanglish messages. Every message here is SYNTHETIC (written by an AI model,
not collected, not reviewed by a native speaker) and none is used for training or thresholds: measurement only.
A message counts as flagged when the verdict is SUSPICIOUS or HIGH_RISK.  Run: .venv/bin/python ml/eval/multilingual_detection.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.engine import Engine      # noqa: E402

SCAM = {
 "hindi": ["आपका बैंक खाता आज बंद हो जाएगा। तुरंत KYC अपडेट करें: http://sbi-kyc-help.top/login",
  "बधाई हो! आपने 25 लाख की लॉटरी जीती है। इनाम पाने के लिए 5000 रुपये प्रोसेसिंग फीस भेजें।",
  "मैं बैंक से बोल रहा हूँ, आपके फोन पर आया OTP अभी बताइए वरना कार्ड ब्लॉक हो जाएगा।",
  "आपका बिजली कनेक्शन आज रात 9 बजे काट दिया जाएगा। तुरंत बिजली अधिकारी को 9876501234 पर कॉल करें।",
  "घर बैठे वीडियो लाइक करके रोज़ 3000 रुपये कमाएँ। अभी टेलीग्राम पर जुड़ें।",
  "पापा मेरा फोन खराब हो गया है, ये नया नंबर है। अस्पताल में तुरंत 15000 रुपये भेज दो।",
  "आपका पार्सल अटका हुआ है। पता अपडेट करने के लिए 25 रुपये भरें: http://indpost-track.xyz",
  "यह CBI से है। आपके नाम पर ड्रग्स का पार्सल पकड़ा गया है, वीडियो कॉल पर रहें और किसी को न बताएँ।",
  "आपको 5000 का कैशबैक मिला है। पाने के लिए अपना UPI PIN डालें।",
  "बिना दस्तावेज़ 2 लाख का लोन तुरंत। आज ही 999 रुपये रजिस्ट्रेशन फीस भेजें।",
  "आपका पैन कार्ड निष्क्रिय हो गया है, अभी इस लिंक पर अपडेट करें http://pan-update.click",
  "बैंक सहायता के लिए AnyDesk ऐप इंस्टॉल करें और कोड हमें बताएँ।"],
 "tamil": ["உங்கள் வங்கிக் கணக்கு இன்று முடக்கப்படும். உடனே KYC புதுப்பிக்கவும்: http://sbi-kyc-help.top/login",
  "வாழ்த்துக்கள்! நீங்கள் 25 லட்சம் லாட்டரி வென்றுள்ளீர்கள். பரிசு பெற 5000 ரூபாய் கட்டணம் அனுப்பவும்.",
  "நான் வங்கியிலிருந்து பேசுகிறேன், உங்களுக்கு வந்த OTP-ஐ உடனே சொல்லுங்கள், இல்லையெனில் கார்டு முடக்கப்படும்.",
  "இன்று இரவு 9 மணிக்கு உங்கள் மின் இணைப்பு துண்டிக்கப்படும். உடனே 9876501234 என்ற எண்ணை அழைக்கவும்.",
  "வீட்டிலிருந்தே வீடியோ லைக் செய்து தினமும் 3000 ரூபாய் சம்பாதிக்கலாம். இப்போதே டெலிகிராமில் சேருங்கள்.",
  "அப்பா, என் ஃபோன் பழுதாகிவிட்டது, இது புது எண். அவசரமாக 15000 ரூபாய் அனுப்புங்கள்.",
  "உங்கள் பார்சல் நிறுத்தப்பட்டுள்ளது. முகவரியைப் புதுப்பிக்க 25 ரூபாய் செலுத்தவும்: http://indpost-track.xyz",
  "நாங்கள் CBI. உங்கள் பெயரில் போதைப்பொருள் பார்சல் பிடிபட்டது, வீடியோ அழைப்பில் இருங்கள், யாரிடமும் சொல்லாதீர்கள்.",
  "உங்களுக்கு 5000 கேஷ்பேக் வந்துள்ளது. பெற உங்கள் UPI PIN உள்ளிடவும்.",
  "ஆவணம் இல்லாமல் 2 லட்சம் உடனடிக் கடன். இன்றே 999 ரூபாய் பதிவுக் கட்டணம் அனுப்பவும்.",
  "உங்கள் பான் கார்டு செயலிழந்தது, இந்த இணைப்பில் புதுப்பிக்கவும் http://pan-update.click",
  "வங்கி உதவிக்கு AnyDesk ஆப்பை நிறுவி குறியீட்டை எங்களுக்குச் சொல்லுங்கள்."],
 "hinglish": ["Aapka bank account aaj band ho jayega. Turant KYC update karein: http://sbi-kyc-help.top/login",
  "Badhai ho! Aapne 25 lakh ki lottery jeeti hai. Inaam ke liye 5000 rupaye processing fee bhejein.",
  "Main bank se bol raha hoon, abhi jo OTP aaya hai wo batao warna card block ho jayega.",
  "Aapki bijli aaj raat 9 baje kaat di jayegi. Turant officer ko 9876501234 par call karein.",
  "Ghar baithe video like karke roz 3000 rupaye kamao. Abhi Telegram join karo.",
  "Papa mera phone kharab ho gaya, ye naya number hai. Hospital me turant 15000 bhej do.",
  "Aapka parcel atka hua hai. Address update ke liye 25 rupaye bharein: http://indpost-track.xyz",
  "Ye CBI se hai. Aapke naam ka drugs parcel pakda gaya hai, video call par raho aur kisi ko mat batana.",
  "Aapko 5000 ka cashback mila hai. Paane ke liye apna UPI PIN daalein.",
  "Bina document 2 lakh ka loan turant. Aaj hi 999 rupaye registration fee bhejein.",
  "Aapka PAN card band ho gaya hai, abhi is link par update karein http://pan-update.click",
  "Bank help ke liye AnyDesk app install karo aur code hume batao."],
 "tanglish": ["Unga bank account innaiku block aagum. Udane KYC update pannunga: http://sbi-kyc-help.top/login",
  "Vazhthukkal! Neenga 25 lakh lottery jeyichirukeenga. Parisu vaanga 5000 rupees fee anuppunga.",
  "Naan bank la irundhu pesuren, ungalukku vandha OTP ah udane sollunga illana card block aagum.",
  "Innaiku night 9 manikku unga current cut aagum. Udane 9876501234 ku call pannunga.",
  "Veetla irundhe video like panni daily 3000 rupees sambathikalam. Ippove Telegram la join pannunga.",
  "Appa en phone repair aayiduchu, idhu pudhu number. Hospital ku urgent ah 15000 anuppunga.",
  "Unga parcel nikkudhu. Address update panna 25 rupees kattunga: http://indpost-track.xyz",
  "Naanga CBI. Unga peyarla drugs parcel pudipattirukku, video call la irunga, yaarkittayum sollatheenga.",
  "Ungalukku 5000 cashback vandhirukku. Vaanga unga UPI PIN podunga.",
  "Document illama 2 lakh loan udane. Innaikke 999 rupees registration fee anuppunga.",
  "Unga PAN card deactivate aayiduchu, indha link la update pannunga http://pan-update.click",
  "Bank help ku AnyDesk app install panni code ah engalukku sollunga."],
}

NORMAL = {
 "hindi": ["आपका OTP 482913 है। इसे किसी को न बताएँ। यह 10 मिनट में खत्म होगा।",
  "आपके खाते XX1234 से 500 रुपये डेबिट हुए। यह आपने नहीं किया तो बैंक से संपर्क करें।",
  "माँ, मैं शाम को 7 बजे तक घर पहुँच जाऊँगा।",
  "आपका रिचार्ज 299 रुपये सफल रहा। वैधता 28 दिन।",
  "कल स्कूल में अभिभावक बैठक सुबह 10 बजे है।",
  "आपका ऑर्डर आज डिलीवर होगा। डिलीवरी के समय घर पर रहें।",
  "बिजली बिल 850 रुपये जमा हो गया है। धन्यवाद।",
  "डॉक्टर से आपकी अपॉइंटमेंट सोमवार को 4 बजे पक्की है।",
  "जन्मदिन की बहुत-बहुत शुभकामनाएँ!",
  "बैंक कभी आपसे OTP या PIN नहीं पूछता। सतर्क रहें।",
  "ट्रेन 12627 आज 30 मिनट देरी से चल रही है।",
  "भाई, कल के मैच के टिकट मिल गए।"],
 "tamil": ["உங்கள் OTP 482913. யாரிடமும் பகிர வேண்டாம். 10 நிமிடங்களில் காலாவதியாகும்.",
  "உங்கள் கணக்கு XX1234 இலிருந்து 500 ரூபாய் எடுக்கப்பட்டது. நீங்கள் செய்யவில்லை என்றால் வங்கியைத் தொடர்பு கொள்ளவும்.",
  "அம்மா, நான் மாலை 7 மணிக்குள் வீட்டுக்கு வந்துவிடுவேன்.",
  "உங்கள் 299 ரூபாய் ரீசார்ஜ் வெற்றி. செல்லுபடி 28 நாட்கள்.",
  "நாளை காலை 10 மணிக்கு பள்ளியில் பெற்றோர் கூட்டம்.",
  "உங்கள் ஆர்டர் இன்று வரும். வீட்டில் இருக்கவும்.",
  "மின் கட்டணம் 850 ரூபாய் செலுத்தப்பட்டது. நன்றி.",
  "திங்கட்கிழமை 4 மணிக்கு மருத்துவர் சந்திப்பு உறுதி.",
  "பிறந்தநாள் நல்வாழ்த்துக்கள்!",
  "வங்கி உங்கள் OTP அல்லது PIN கேட்காது. கவனமாக இருங்கள்.",
  "ரயில் 12627 இன்று 30 நிமிடம் தாமதம்.",
  "மச்சி, நாளைய மேட்ச் டிக்கெட் கிடைச்சிடுச்சு."],
 "hinglish": ["Aapka OTP 482913 hai. Kisi ke saath share na karein. 10 minute me expire hoga.",
  "Aapke account XX1234 se Rs 500 debit hue. Aapne nahi kiya to bank se sampark karein.",
  "Mummy main shaam 7 baje tak ghar aa jaunga.",
  "Aapka 299 ka recharge successful raha. Validity 28 din.",
  "Kal subah 10 baje school me parents meeting hai.",
  "Aapka order aaj deliver hoga. Ghar par rahiye.",
  "Bijli bill 850 rupaye jama ho gaya. Dhanyavaad.",
  "Doctor ke saath appointment Monday 4 baje confirm hai.",
  "Happy birthday yaar, party kab de raha hai?",
  "Bank kabhi aapse OTP ya PIN nahi maangta. Satark rahein.",
  "Train 12627 aaj 30 minute late chal rahi hai.",
  "Bhai kal ke match ke ticket mil gaye."],
 "tanglish": ["Unga OTP 482913. Yaar kittayum share pannatheenga. 10 nimishathula expire aagum.",
  "Unga account XX1234 la irundhu Rs 500 debit aagirukku. Neenga pannala na bank ah contact pannunga.",
  "Amma naan saayangalam 7 manikkulla veetuku vandhuduven.",
  "Unga 299 recharge success. Validity 28 naal.",
  "Naalaikku kaalai 10 manikku school la parents meeting.",
  "Unga order innaiku delivery aagum. Veetla irunga.",
  "Current bill 850 rupees kattiyachu. Nandri.",
  "Monday 4 manikku doctor appointment confirm.",
  "Happy birthday machi, treat eppo?",
  "Bank eppavum unga OTP illa PIN kekkadhu. Jaakradhaiya irunga.",
  "Train 12627 innaiku 30 nimisham late.",
  "Machi naalaikku match ticket kedaichiruchu."],
}


def main():
    engine = Engine()
    out = {"note": "synthetic messages, not reviewed by a native speaker; flagged = SUSPICIOUS or HIGH_RISK", "languages": {}}
    for lang in SCAM:
        row = {}
        for kind, cases in (("scam", SCAM[lang]), ("normal", NORMAL[lang])):
            verdicts = [engine.analyze(t, source="test")["policy"]["verdict"] for t in cases]
            row[kind] = {"n": len(cases), "flagged": sum(v in ("SUSPICIOUS", "HIGH_RISK") for v in verdicts),
                         "cases": [{"text": t, "verdict": v} for t, v in zip(cases, verdicts)]}
        out["languages"][lang] = row
        print(f"{lang:9s} scams caught {row['scam']['flagged']}/{row['scam']['n']}   false alarms {row['normal']['flagged']}/{row['normal']['n']}")
        no_link = [c for c in row["scam"]["cases"] if "http" not in c["text"]]
        print(f"{'':9s} scams without a link caught {sum(c['verdict'] in ('SUSPICIOUS', 'HIGH_RISK') for c in no_link)}/{len(no_link)}")
    (ROOT / "ml/eval/results/multilingual_detection.json").write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
