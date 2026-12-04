/**
 * Sender-side (buyer) PII detector — SovGuard sender-pii v1.
 *
 * Finds personal data a HUMAN SENDER is about to share (cards, SSN/SIN, keys,
 * seed phrases, names, addresses, emails, phones, wallets) so the host can let
 * them review it before the text leaves them.
 *
 * ZERO IMPORTS ON PURPOSE: this file is copied byte-identical into the API
 * repo, the j41 server and (types stripped) the j41 dashboard, and must run in
 * a browser. Card/SSN/email/secret shapes mirror src/outbound/{pii,secrets}.ts
 * (test/sender-pii.test.ts has a parity check). Phone, name and address
 * matching are heuristics tuned for human free text: no user-registered data.
 *
 * Previews are masked and never contain the raw value. Callers must never log
 * the raw matched text.
 */

export type SenderPiiKind =
  | 'card' | 'ssn' | 'sin' | 'private_key' | 'cloud_key' | 'crypto_key' | 'seed_phrase'
  | 'api_key' | 'email' | 'phone' | 'wallet' | 'name' | 'address';

export interface SenderPiiFinding {
  kind: SenderPiiKind;
  highRisk: boolean;
  /** Human label, e.g. "Card number". */
  label: string;
  /** Masked description, e.g. "card ending 1111". Never the raw value. */
  preview: string;
  /** Span in the scanned text: text.slice(start, end) is the value. */
  start: number;
  end: number;
  /** Names only: findings with the same group are the same person. */
  group?: string;
}

export interface SenderPiiResult {
  findings: SenderPiiFinding[];
  /** True if ANY finding is high-risk (computed before the findings cap). */
  highRisk: boolean;
  /** Set when more than SENDER_PII_MAX_FINDINGS were found; high-risk findings are kept first. */
  truncated?: boolean;
}

export const SENDER_PII_VERSION = '1';
/** Upper bound on findings returned (bounds response size and review UI on adversarial input). */
export const SENDER_PII_MAX_FINDINGS = 500;

export const SENDER_HIGH_RISK_KINDS: readonly SenderPiiKind[] = [
  'card', 'ssn', 'sin', 'private_key', 'cloud_key', 'seed_phrase', 'crypto_key',
];

const LABELS: Record<SenderPiiKind, string> = {
  card: 'Card number',
  ssn: 'Social Security number',
  sin: 'Social Insurance number',
  private_key: 'Private key',
  cloud_key: 'Cloud credential',
  crypto_key: 'Crypto wallet key',
  seed_phrase: 'Wallet recovery phrase',
  api_key: 'API token',
  email: 'Email address',
  phone: 'Phone number',
  wallet: 'Crypto wallet address',
  name: 'Name',
  address: 'Address',
};

const PLACEHOLDERS: Record<Exclude<SenderPiiKind, 'name'>, string> = {
  card: '[REDACTED_CC]',
  ssn: '[REDACTED_SSN]',
  sin: '[REDACTED_SIN]',
  private_key: '[REDACTED_KEY]',
  cloud_key: '[REDACTED_KEY]',
  crypto_key: '[REDACTED_KEY]',
  seed_phrase: '[REDACTED_SEED]',
  api_key: '[REDACTED_KEY]',
  email: '[REDACTED_EMAIL]',
  phone: '[REDACTED_PHONE]',
  wallet: '[REDACTED_WALLET]',
  address: '[ADDRESS]',
};

// ── Data ────────────────────────────────────────────────────────────────────

/** BIP39 English wordlist (2048 words, sha256 2f5eed53…dbda of the official english.txt). */
const BIP39_WORDS = 'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo';
/** Common given names (lowercase). */
const FIRST_NAMES = 'aaliyah aaron aarti aba abigail adaeze adam ade adebayo aditya adrian adriana agnieszka ahmed aiden aiko aisha ajay akosua alan albert alberto alejandra alejandro alessandro alessia alex alexander alexei alexis ali alice allison ally ama amanda amara amelia amelie amina amir amit amy ana ananya anastasia anders andrea andrei andres andrew andy angela anil anita anjali ankit ann anna anne anthony antoine antonio aria arjun arthur arturo arun asher ashley astrid audrey aurelie aurora austin ava avery axel babajide barbara beatriz becca ben benjamin benoit bentley beth betty beverly bilal billy bisi bob bobby boris brandon brayden brenda brian brigitte brittany brooklyn bruce bryan caleb cameron camila camille carl carlos carmen carol caroline carolyn carson carter catherine celine cesar charles charlotte cheryl chiara chinedu chioma chloe chris christian christina christine christopher chuck chukwuemeka claire clara cole colin colton connor cynthia damian dan daniel daniela danielle danny dave david deborah debra declan deepak deepika delilah denise dennis diana diane diego dieter divya dmitri dominic donald donna dorothy douglas drew dylan easton eduardo edward efua ekaterina eleanor elena eli eliana elijah elisa elizabeth ella elodie emeka emilia emilio emily emma emmanuel emmett enrique eric erik ethan etienne eunji evan evelyn everett everly ezra faisal fang fatima federica felipe femi fernanda fernando folake frances francesca francesco francisco francois fred freya funmi gabriel gabriela gabriella galina gary genesis george gerald giorgia giovanni giulia giuseppe gloria greg gregory greta gustavo hamza hana hank hannah hans hao harold harper haruto hassan hazel heather hector helen helene henrik henry hiroshi huda hudson hugo hui hunter hussein hyun ian ibrahim ifeanyi igor imran ingrid irina isaac isabel isabella isabelle isha isla ivan ivy jabari jace jackson jacob jacqueline jacques jake jakub james janet janice jason javier jaxon jean jeff jeffrey jen jennifer jeremy jerry jess jesse jessica jian jim jimmy jing jisoo jiwoo joan joanna joe johan john johnny jon jonathan jordan jorge jose joseph josephine josh joshua joyce juan judith judy julian julie julien juliette jun jurgen justin kai karan karen karim katarzyna kate katherine kathleen kathryn katie kavita kavya kayla keiko keith kelly ken kenji kennedy kenneth kenny kevin khadija khalid kimberly kinsley klaus kofi krishna krzysztof kwabena kwame kyle lakshmi landon larry lars laura lauren laurent lawrence layla leah lei leila leo levi li liam lincoln linda lindiwe ling lisa liz logan lorena lorenzo lori louis luca lucas lucia lucy ludmila luis luke madelyn madison magdalena malgorzata mandla manish manon manuel marco marcus marek margaret maria mariam mariana marie marilyn mario martha martina mary mason mateo mathieu mathilde matt matteo matthew maverick max maya meera megan mei melissa mia micah michael michelle miguel mikael mike mikhail miles ming minho minji mohamed mohammed muhammad mustafa na nancy naomi natalia natalie natasha nathalie nathan nathaniel neha ngozi nicholas nick nicolas nicole nikhil nikolai nils nisha nneka noah nolan nomvula noor nora obinna oleg olga oliver olivia olivier oluwaseun omar oscar owen pablo paisley pamela patricia patrick paul paula pavel pawel pedro penelope pete peter phil philippe pierre pilar piotr pooja pranav priya quinn rachel rafael rahul raj rajesh ramesh ramon randy raquel rashid raul ravi rebecca remi ren ricardo richard rick ricky riley riya robert rodrigo roger rohan roman ron ronald rosa ruth ryan ryder sabine sadie sakura salma sam samantha samir samuel sandra sanjay santiago sara sarah savannah scarlett scott sean sebastian segun seojun seoyeon sergei sergio sharon shirley shreya siddharth sigrid silas silvia sipho skylar sneha sofia sophia sophie sota stefan stefano stephanie stephen steve steven sue sunil sunita suresh susan sven svetlana swati sylvie takashi tao tariq tatiana ted tendai teresa terry thabo thandiwe themba theodore theresa thierry thomas tim timothy titilayo tom tomasz tommy tony tristan tunde tyler ursula valentina valeria veronica victoria vikram viktor vincent virginia vivek vladimir walter wayne wei weston william willie wolfgang wyatt xavier ximena xiu yan yang yasmin yaw yelena yuki yuko yumi yuri yusuf zach zachary zainab zanele zoey';
/** Given names that are also common words/places: only count with a name cue. */
const AMBIGUOUS_NAMES = 'al amber angel april art august aurora austin autumn avery ben bill bishop bob brooklyn carolina carter cash chance charlotte chase chip cliff colt crystal daisy dallas dash dawn dean don drew duke earl echo eden eve faith fern frank gale gay gene genesis georgia glen grace guy happy harper hazel heath herb holly hope hunter iris ivy jack jade jasper jay jewel jordan joy june kennedy king kit lance lane lee les lily lincoln london luna madison marina mark mason max may mercy miles misty nick nova page paige paris parker pat pearl penny price quinn ray reed rich riley rob rocky rose royal ruby rusty sage said sam savannah scott sky skylar star stella sterling stone storm sue summer sunny sydney tanner taylor terry ty victor victoria violet virginia wade ward will wolf woody young';

let bip39Set: Set<string> | null = null;
let firstNameSet: Set<string> | null = null;
let ambiguousSet: Set<string> | null = null;
function bip39(): Set<string> { return (bip39Set ??= new Set(BIP39_WORDS.split(' '))); }
function firstNames(): Set<string> { return (firstNameSet ??= new Set(FIRST_NAMES.split(' '))); }
function ambiguous(): Set<string> { return (ambiguousSet ??= new Set(AMBIGUOUS_NAMES.split(' '))); }

/** Capitalized words that are not surnames when they follow a first name. */
const NOT_SURNAME = new Set([
  'the', 'and', 'or', 'but', 'is', 'was', 'are', 'has', 'had', 'will', 'would', 'can', 'could', 'should', 'please',
  'thanks', 'thank', 'hi', 'hello', 'dear', 'street', 'st', 'avenue', 'ave', 'road', 'rd', 'lane', 'drive', 'way',
  'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday', 'january', 'february', 'march',
  'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december', 'i', 'we', 'you', 'he',
  'she', 'they', 'it', 'my', 'our', 'your', 'his', 'her', 'their', 'this', 'that', 'these', 'those', 'if', 'when',
  'then', 'so', 'also', 'here', 'there', 'said', 'says', 'from', 'to', 'in', 'on', 'at', 'for', 'with', 'by', 'of',
]);

// ── Patterns ────────────────────────────────────────────────────────────────

const B58 = '[1-9A-HJ-NP-Za-km-z]';
const PEM_KIND = '(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?';
// Full blocks are found with indexOf, not `BEGIN[\s\S]*?END` (that rescans to the end of the text from
// every BEGIN when no END exists: quadratic on a header flood).
const PEM_BEGIN_RE = new RegExp(`-----BEGIN ${PEM_KIND}-----`, 'g');
const PEM_END_AT_RE = new RegExp(`-----END ${PEM_KIND}-----`, 'y');
// Header without an END marker: swallow following base64 body lines.
const PEM_OPEN_RE = new RegExp(
  `-----BEGIN ${PEM_KIND}-----(?:\\r?\\n(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]*={1,2}))*`,
  'g',
);

const CARD_RE = /(?<![\d-])\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{1,4}(?![\d-])/g;
const AMEX_RE = /(?<![\d-])3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}(?![\d-])/g;
const SSN_RE = /(?<![\d-])(\d{3})-(\d{2})-(\d{4})(?![\d-])/g;
const SIN_RE = /(?<![\d-])([1-79]\d{2})([ -]?)(\d{3})\2(\d{3})(?![\d-])/g;
const SIN_CUE_RE = /\b(?:SIN|S\.I\.N\.?|social insurance(?: number| no\.?)?)\b(?:[\s:#-]|\bis\b)*$/i;
const EMAIL_RE = /\b[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b/g;

// Groups of digits joined by space/dot/dash, optional +CC and (area).
// Not glued to letters/digits/colons (times, IDs, longer digit runs).
const PHONE_RE = /(?<![\w+]|\d[\s.-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.-]?)?\d{1,5}(?:[\s.-]\d{2,6}){1,4}(?![\w:]|[\s.-]?\d)/g;
const NANP_RE = /^(?:\+?1[-.\s]?)?(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]\d{4}$/;
const IPV4_LIKE_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const PHONE_CUE_RE = /\b(?:phone|tel|telephone|cell|cellphone|mobile|call|text|sms|whatsapp|signal|fax|contact|reach me|ring)\b/i;
/** A reference label directly before a number: it is an ID, not a phone/SIN. */
const REF_CUE_RE = /\b(?:invoice|inv|order|ref|reference|account|acct|id|ticket|tracking|po|sku|serial|case|confirmation|booking|transaction|txn|tx|isbn|part|item|model|version|build|batch|lot)\b(?:\s*(?:no\.?|num(?:ber)?|#|:|=|-|is|was))*\s*$/i;

interface ShapeRule { re: RegExp; kind: SenderPiiKind; name: string; prefix: number }
const SECRET_RULES: ShapeRule[] = [
  { re: /\bAKIA[0-9A-Z]{16}\b/g, kind: 'cloud_key', name: 'AWS key', prefix: 4 },
  { re: /\bASIA[0-9A-Z]{16}\b/g, kind: 'cloud_key', name: 'AWS key', prefix: 4 },
  { re: /\bAIza[A-Za-z0-9_-]{35}\b/g, kind: 'cloud_key', name: 'Google API key', prefix: 4 },
  { re: /\bsk-[A-Za-z0-9]{20,}\b/g, kind: 'api_key', name: 'API key', prefix: 3 },
  { re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, kind: 'api_key', name: 'GitHub token', prefix: 4 },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, kind: 'api_key', name: 'Slack token', prefix: 4 },
  // JWT: must start at a token boundary, segments matched atomically (lookahead + backreference) so a
  // dot-less run fails in linear time instead of backtracking from every "eyJ".
  { re: /(?<![A-Za-z0-9_-])eyJ(?=([A-Za-z0-9_-]{10,}))\1\.(?=([A-Za-z0-9_-]{10,}))\2\.(?=([A-Za-z0-9_-]{10,}))\3/g, kind: 'api_key', name: 'JWT', prefix: 3 },
  { re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g, kind: 'api_key', name: 'Stripe key', prefix: 8 },
  // Crypto wallet keys. Verus/Komodo WIF = prefix 0xBC → 'U', 52 chars.
  { re: new RegExp(`\\bU${B58}{51}\\b`, 'g'), kind: 'crypto_key', name: 'Verus private key', prefix: 1 },
  { re: new RegExp(`\\b5[HJK]${B58}{49}\\b`, 'g'), kind: 'crypto_key', name: 'Bitcoin private key', prefix: 1 },
  { re: new RegExp(`\\b[KL]${B58}{51}\\b`, 'g'), kind: 'crypto_key', name: 'Bitcoin private key', prefix: 1 },
  { re: new RegExp(`\\b[xyzt]prv${B58}{100,112}\\b`, 'g'), kind: 'crypto_key', name: 'Extended private key', prefix: 4 },
  { re: /\bsecret-extended-key-(?:main|test)1[a-z0-9]{100,}\b/g, kind: 'crypto_key', name: 'Shielded spending key', prefix: 19 },
  { re: /\bzxview(?:s|testsapling)1[a-z0-9]{100,}\b/g, kind: 'crypto_key', name: 'Shielded viewing key', prefix: 7 },
];
// Bounded gaps only: an unbounded `\s*[:=]?\s*` backtracks quadratically on whitespace runs.
const HEX_KEY_RE = /\b(?:private|priv|secret)[ _-]?key\b(?:[ \t]{0,4}\([A-Za-z ]{1,16}\))?\s{0,4}(?:(?:is|[:=])\s{0,4})?((?:0x)?[0-9a-fA-F]{64})(?![0-9a-fA-F])/gi;
const AWS_SECRET_RE = /\baws_secret_access_key\b[ \t]{0,4}[:=][ \t]{0,4}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi;

const WALLET_RULES: Array<{ re: RegExp; name: string; needsLetter?: boolean }> = [
  { re: /\bbc1[a-zA-HJ-NP-Z0-9]{25,87}\b/g, name: 'BTC' },
  { re: new RegExp(`\\b[13]${B58}{25,34}\\b`, 'g'), name: 'BTC', needsLetter: true },
  { re: /\b0x[0-9a-fA-F]{40}\b/g, name: 'ETH' },
  { re: /\b[48][0-9A-Za-z]{94}\b/g, name: 'XMR' },
  { re: new RegExp(`\\b[LM]${B58}{25,34}\\b`, 'g'), name: 'LTC', needsLetter: true },
];

// Addresses
const STREET_SUFFIX = 'Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Crescent|Cres|Place|Pl|Way|Terrace|Terr|Trail|Trl|Parkway|Pkwy|Highway|Hwy|Circle|Cir|Square|Sq|Close|Grove|Gardens|Gdns|Row|Mews|Heights|Hts|Alley';
const UNIT = String.raw`(?:,?\s*(?:Apt|Apartment|Suite|Ste|Unit|#)\.?\s*[A-Za-z0-9-]+)?`;
const STREET_RE = new RegExp(
  String.raw`\b\d{1,6}[A-Za-z]?(?:-\d{1,6})?\s+(?:[A-Z][A-Za-z'’.-]*\s+){1,4}(?:${STREET_SUFFIX})\b${UNIT}`, 'g');
const FR_STREET_RE = /\b\d{1,6}[A-Za-z]?,?\s+(?:[Rr]ue|[Cc]hemin|[Bb]oulevard|[Bb]oul\.|[Aa]venue|[Aa]v\.)\s+(?:(?:de la|du|des|de|d['’])\s*)?[A-Z][A-Za-z'’.-]*(?:\s+[A-Z][A-Za-z'’.-]*){0,3}/g;
const PO_BOX_RE = /\b(?:P\.?\s?O\.?\s?Box|Post Office Box)\s+\d{1,8}\b/gi;
const CA_POSTAL_RE = /\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]\d[ABCEGHJ-NPRSTV-Z]\d\b/g;
const UK_POSTCODE_RE = /\b[A-PR-UWYZ][A-HK-Y]?\d[A-Z\d]?\s+\d[ABD-HJLNP-UW-Z]{2}\b/g;
// State codes that are also common words/abbreviations ("IN 12345") need the city comma: "Indianapolis, IN 46204".
const US_ZIP_RE = /(?:(?<=,[ \t]{0,3})(?:AL|CO|DE|HI|ID|IN|LA|MA|ME|MO|OH|OK|OR|PA)|\b(?:AK|AZ|AR|CA|CT|FL|GA|IL|IA|KS|KY|MD|MI|MN|MS|MT|NE|NV|NH|NJ|NM|NY|NC|ND|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC))[ \t]+\d{5}(?:-\d{4})?\b/g;

// Names
// Unicode-aware (José, Nguyễn), bounded repeats (an unbounded `(?:-[A-Z]?[a-z]+)*` goes quadratic on
// "Aa-Aa-…"), and never ends mid-word. All name regexes use the `u` flag.
const LO = String.raw`[\p{Ll}\p{M}]{1,30}`;
const TOK = String.raw`(?:Ma?c\p{Lu}${LO}|\p{Lu}${LO}(?:['’-]\p{Lu}?${LO}){0,3})(?![\p{L}\p{M}])`;
const NOT_IN_WORD = String.raw`(?<![\p{L}\p{M}\d_])`;
const NAME_ANY_CUE_RE = new RegExp(
  String.raw`\b(?:[Mm]y (?:full )?name is|[Mm]y name's|[Cc]all me|(?:[Ff]ull )?[Nn]ame\s*:)\s*(${TOK}(?:[ \t]+${TOK}){0,2})`, 'gu');
const NAME_SELF_CUE_RE = new RegExp(
  String.raw`\b(?:I'm|I’m|I am|[Tt]his is|[Ii]t's|[Ii]t’s|[Ii]t is)\s+(${TOK}(?:[ \t]+${TOK}){0,2})`, 'gu');
const NAME_TITLE_RE = new RegExp(String.raw`\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof)\.?\s+(${TOK}(?:[ \t]+${TOK})?)`, 'gu');
const NAME_SIGNOFF_RE = new RegExp(
  String.raw`(?:^|\n)[ \t]*(?:[Tt]hanks|[Tt]hank you|[Rr]egards|[Kk]ind regards|[Bb]est regards|[Bb]est|[Cc]heers|[Ss]incerely|[Yy]ours(?: truly| sincerely)?|[Ww]armly|[Bb]est wishes)[,.!]?[ \t]*\r?\n[ \t]*(${TOK}(?:[ \t]+${TOK}){0,2})[ \t]*(?=\r?\n|$)`,
  'gu');
const NAME_PAIR_RE = new RegExp(String.raw`${NOT_IN_WORD}(${TOK})(?:[ \t]+\p{Lu}\.)?[ \t]+(${TOK})`, 'gu');

// ── Helpers ─────────────────────────────────────────────────────────────────

function luhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function lastDigits(s: string, n: number): string {
  return s.replace(/\D/g, '').slice(-n);
}

function maskEmail(email: string): string {
  const at = email.indexOf('@');
  return `${email[0]}•••${email.slice(at)}`;
}

function maskName(name: string): string {
  return name.split(/\s+/).map((w) => `${w[0]}•••`).join(' ');
}

function windowBefore(text: string, start: number, n = 30): string {
  const w = text.slice(Math.max(0, start - n), start);
  const nl = w.lastIndexOf('\n');
  return nl >= 0 ? w.slice(nl + 1) : w;
}

function* matches(re: RegExp, text: string): Generator<RegExpExecArray> {
  const local = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  let m: RegExpExecArray | null;
  while ((m = local.exec(text)) !== null) {
    if (m[0].length === 0) { local.lastIndex++; continue; }
    yield m;
  }
}

/** Non-overlapping [start,end) spans kept sorted by start: O(log n) overlap checks. */
class SpanSet {
  private starts: number[] = [];
  private ends: number[] = [];
  private lowerBound(x: number): number {
    let lo = 0; let hi = this.starts.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (this.starts[mid] < x) lo = mid + 1; else hi = mid; }
    return lo;
  }
  overlaps(start: number, end: number): boolean {
    const i = this.lowerBound(start);
    if (i < this.starts.length && this.starts[i] < end) return true;
    return i > 0 && this.ends[i - 1] > start;
  }
  tryAdd(start: number, end: number): boolean {
    if (this.overlaps(start, end)) return false;
    const i = this.lowerBound(start);
    this.starts.splice(i, 0, start);
    this.ends.splice(i, 0, end);
    return true;
  }
}

function make(kind: SenderPiiKind, start: number, end: number, preview: string, group?: string): SenderPiiFinding {
  const f: SenderPiiFinding = { kind, highRisk: SENDER_HIGH_RISK_KINDS.includes(kind), label: LABELS[kind], preview, start, end };
  if (group !== undefined) f.group = group;
  return f;
}

function isFirstName(token: string, cued: boolean): boolean {
  const t = token.toLowerCase();
  if (!firstNames().has(t) && !ambiguous().has(t)) return false;
  return cued || !ambiguous().has(t);
}

/** Drop trailing tokens that are clearly not part of a name ("Daniel Okafor Please"). */
function trimName(name: string): string {
  const parts = name.split(/[ \t]+/);
  while (parts.length > 1 && NOT_SURNAME.has(parts[parts.length - 1].toLowerCase())) parts.pop();
  return parts.join(' ');
}

// ── Detectors ───────────────────────────────────────────────────────────────

function detectPemBlocks(text: string, out: SenderPiiFinding[]): void {
  let nextEnd = -2; // index of the next valid END marker at/after the cursor; -1 = none left
  let endLen = 0;
  let coveredTo = 0;
  for (const m of matches(PEM_BEGIN_RE, text)) {
    if (m.index < coveredTo) continue; // BEGIN inside a block already reported
    const from = m.index + m[0].length;
    if (nextEnd === -1) return;
    if (nextEnd < from) {
      nextEnd = text.indexOf('-----END ', from);
      while (nextEnd >= 0) {
        PEM_END_AT_RE.lastIndex = nextEnd;
        const e = PEM_END_AT_RE.exec(text);
        if (e) { endLen = e[0].length; break; }
        nextEnd = text.indexOf('-----END ', nextEnd + 1);
      }
      if (nextEnd < 0) { nextEnd = -1; return; }
    }
    coveredTo = nextEnd + endLen;
    out.push(make('private_key', m.index, coveredTo, 'private key block'));
  }
}

function detectSeedPhrases(text: string, out: SenderPiiFinding[]): void {
  const words = bip39();
  const VALID = [24, 21, 18, 15, 12];
  let run: Array<{ start: number; end: number }> = [];
  let prevEnd = -1;
  const flush = () => {
    if (run.length >= 12) {
      // Real phrases are 12/15/18/21/24 words; extra leading words are labels
      // that happen to be BIP39 words ("seed", "phrase", "words"…).
      const len = VALID.find((v) => v <= run.length) ?? 12;
      const words = run.slice(run.length - len);
      out.push(make('seed_phrase', words[0].start, words[words.length - 1].end, `${len}-word recovery phrase`));
    }
    run = [];
  };
  for (const m of matches(/[A-Za-z]+/g, text)) {
    const inList = words.has(m[0].toLowerCase());
    // Separators seen in wallet backups: spaces/newlines, numbering, JSON/CSV quotes and brackets, pipes,
    // slashes, bullets, column alignment.
    const gapOk = prevEnd >= 0 && m.index - prevEnd <= 16
      && /^[\s,;.:\-–—()#\d"'“”‘’[\]{}|/_*•·]*$/.test(text.slice(prevEnd, m.index));
    const span = { start: m.index, end: m.index + m[0].length };
    if (inList && run.length > 0 && gapOk) {
      run.push(span);
    } else {
      flush();
      if (inList) run.push(span);
    }
    prevEnd = m.index + m[0].length;
  }
  flush();
}

function detectNames(text: string, out: SenderPiiFinding[]): void {
  const found: Array<{ start: number; end: number; name: string }> = [];
  const add = (start: number, name: string) => {
    const clean = trimName(name);
    if (clean.length < 2) return;
    found.push({ start, end: start + clean.length, name: clean });
  };
  const groupStart = (m: RegExpExecArray) => m.index + m[0].lastIndexOf(m[1]);

  for (const m of matches(NAME_ANY_CUE_RE, text)) add(groupStart(m), m[1]);
  for (const m of matches(NAME_TITLE_RE, text)) add(groupStart(m), m[1]);
  for (const m of matches(NAME_SIGNOFF_RE, text)) add(groupStart(m), m[1]);
  for (const m of matches(NAME_SELF_CUE_RE, text)) {
    // "I'm Happy/Rich/Sunny…": adjectives — only unambiguous first names count here.
    if (isFirstName(m[1].split(/[ \t]+/)[0], false)) add(groupStart(m), m[1]);
  }
  for (const m of matches(NAME_PAIR_RE, text)) {
    if (isFirstName(m[1], false) && !NOT_SURNAME.has(m[2].toLowerCase()) && !isFirstName(m[2], false)) {
      add(m.index, m[0]);
    }
  }

  // Merge overlaps (keep the longest), assign groups by full name.
  found.sort((a, b) => (b.end - b.start) - (a.end - a.start) || a.start - b.start);
  const kept: typeof found = [];
  const keptSpans = new SpanSet();
  for (const f of found) if (keptSpans.tryAdd(f.start, f.end)) kept.push(f);
  // A lone first name from a cue/sign-off ("Call me Daniel", "Thanks,\nJohn") is the same person as a
  // full name found elsewhere that contains it: same group, same [NAME_n].
  const fullNameOf = new Map<string, string>(); // lowercased token → group of a multi-token name
  for (const k of kept) {
    const parts = k.name.split(/[ \t]+/);
    if (parts.length > 1) for (const p of parts) if (!fullNameOf.has(p.toLowerCase())) fullNameOf.set(p.toLowerCase(), k.name.toLowerCase());
  }
  const groupOf = new Map<string, string>(); // token → group
  for (const k of kept) {
    const single = !/[ \t]/.test(k.name);
    const group = (single && fullNameOf.get(k.name.toLowerCase())) || k.name.toLowerCase();
    out.push(make('name', k.start, k.end, `name ${maskName(k.name)}`, group));
    for (const tok of k.name.split(/[ \t]+/)) {
      if (tok.length >= 3 && !ambiguous().has(tok.toLowerCase()) && !groupOf.has(tok)) groupOf.set(tok, group);
    }
  }
  // Later standalone mentions of a found name's tokens join its group.
  // Capped: each token is one pass over the text (bounds adversarial files).
  let passes = 0;
  for (const [tok, group] of groupOf) {
    if (++passes > 64) break;
    const re = new RegExp(`${NOT_IN_WORD}${tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{M}\\d_])`, 'gu');
    for (const m of matches(re, text)) {
      const s = m.index; const e = s + tok.length;
      if (keptSpans.overlaps(s, e)) continue;
      out.push(make('name', s, e, `name ${maskName(tok)}`, group));
    }
  }
}

function detectAddresses(text: string, out: SenderPiiFinding[]): void {
  for (const m of matches(STREET_RE, text)) {
    const suffix = (m[0].match(new RegExp(`\\b(?:${STREET_SUFFIX})\\b`, 'g')) ?? []).pop() ?? 'street';
    out.push(make('address', m.index, m.index + m[0].length, `street address (•• ${suffix})`));
  }
  for (const m of matches(FR_STREET_RE, text)) out.push(make('address', m.index, m.index + m[0].length, 'street address (•• rue)'));
  for (const m of matches(PO_BOX_RE, text)) out.push(make('address', m.index, m.index + m[0].length, 'PO box'));
  for (const m of matches(CA_POSTAL_RE, text)) out.push(make('address', m.index, m.index + m[0].length, 'Canadian postal code'));
  for (const m of matches(UK_POSTCODE_RE, text)) out.push(make('address', m.index, m.index + m[0].length, 'UK postcode'));
  for (const m of matches(US_ZIP_RE, text)) out.push(make('address', m.index, m.index + m[0].length, 'US ZIP code'));
}

// ── Public API ──────────────────────────────────────────────────────────────

export function scanSender(text: string): SenderPiiResult {
  if (typeof text !== 'string' || text.length === 0) return { findings: [], highRisk: false };
  const raw: SenderPiiFinding[] = [];

  // Private keys: full blocks first, then headers without END.
  detectPemBlocks(text, raw);
  for (const m of matches(PEM_OPEN_RE, text)) raw.push(make('private_key', m.index, m.index + m[0].length, 'private key block'));

  detectSeedPhrases(text, raw);

  for (const m of matches(CARD_RE, text)) {
    const digits = m[0].replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) {
      raw.push(make('card', m.index, m.index + m[0].length, `card ending ${digits.slice(-4)}`));
    }
  }

  for (const m of matches(AMEX_RE, text)) {
    const digits = m[0].replace(/\D/g, '');
    if (luhn(digits)) raw.push(make('card', m.index, m.index + m[0].length, `card ending ${digits.slice(-4)}`));
  }

  for (const m of matches(SSN_RE, text)) {
    const area = parseInt(m[1], 10);
    if (area > 0 && area < 900 && area !== 666 && m[2] !== '00' && m[3] !== '0000') {
      raw.push(make('ssn', m.index, m.index + m[0].length, `SSN ending ${m[3]}`));
    }
  }

  for (const m of matches(SIN_RE, text)) {
    const digits = m[1] + m[3] + m[4];
    if (!luhn(digits)) continue;
    const before = windowBefore(text, m.index);
    if (REF_CUE_RE.test(before)) continue;
    // Only the dashed 3-3-3 shape stands alone; spaced/bare 9 digits ("paid 130 692 544 sats") need a SIN cue.
    if (m[2] !== '-' && !SIN_CUE_RE.test(before)) continue;
    raw.push(make('sin', m.index, m.index + m[0].length, `SIN ending ${m[4]}`));
  }

  for (const rule of SECRET_RULES) {
    for (const m of matches(rule.re, text)) {
      raw.push(make(rule.kind, m.index, m.index + m[0].length, `${rule.name} ${m[0].slice(0, rule.prefix)}…`));
    }
  }
  for (const m of matches(HEX_KEY_RE, text)) {
    const s = m.index + m[0].lastIndexOf(m[1]);
    raw.push(make('crypto_key', s, s + m[1].length, 'hex private key'));
  }
  for (const m of matches(AWS_SECRET_RE, text)) {
    const s = m.index + m[0].lastIndexOf(m[1]);
    raw.push(make('cloud_key', s, s + m[1].length, 'AWS secret key'));
  }

  for (const m of matches(EMAIL_RE, text)) {
    if (m[0].includes('..')) continue;
    raw.push(make('email', m.index, m.index + m[0].length, maskEmail(m[0])));
  }

  for (const m of matches(PHONE_RE, text)) {
    const v = m[0];
    const digitCount = v.replace(/\D/g, '').length;
    if (digitCount < 10 || digitCount > 15) continue;
    if (IPV4_LIKE_RE.test(v)) continue;
    const before = windowBefore(text, m.index);
    if (REF_CUE_RE.test(before)) continue;
    const strongShape = v.startsWith('+') || v.includes('(') || NANP_RE.test(v);
    if (!strongShape && !PHONE_CUE_RE.test(before)) continue;
    raw.push(make('phone', m.index, m.index + v.length, `phone ending ${lastDigits(v, 4)}`));
  }

  for (const rule of WALLET_RULES) {
    for (const m of matches(rule.re, text)) {
      if (rule.needsLetter && !/[A-Za-z]/.test(m[0].slice(1))) continue;
      const v = m[0];
      raw.push(make('wallet', m.index, m.index + v.length, `${rule.name} wallet ${v.slice(0, 4)}…${v.slice(-4)}`));
    }
  }

  detectAddresses(text, raw);
  detectNames(text, raw);

  // Resolve overlaps: high-risk first, then longer span, then earlier.
  raw.sort((a, b) =>
    Number(b.highRisk) - Number(a.highRisk) || (b.end - b.start) - (a.end - a.start) || a.start - b.start);
  const accepted: SenderPiiFinding[] = [];
  const spans = new SpanSet();
  for (const f of raw) if (spans.tryAdd(f.start, f.end)) accepted.push(f);
  const highRisk = accepted.some((f) => f.highRisk);
  if (accepted.length > SENDER_PII_MAX_FINDINGS) {
    accepted.sort((a, b) => Number(b.highRisk) - Number(a.highRisk) || a.start - b.start);
    const kept = accepted.slice(0, SENDER_PII_MAX_FINDINGS).sort((a, b) => a.start - b.start);
    return { findings: kept, highRisk, truncated: true };
  }
  accepted.sort((a, b) => a.start - b.start);
  return { findings: accepted, highRisk };
}

/**
 * Replace the spans of the findings passed in (callers pass only the ones the
 * user chose to censor). Names become [NAME_n], numbered by first appearance
 * of each group among the findings passed in.
 */
export function redactSender(text: string, findings: readonly SenderPiiFinding[]): string {
  if (findings.length === 0) return text;
  const nameIndex = new Map<string, number>();
  for (const f of [...findings].sort((a, b) => a.start - b.start)) {
    if (f.kind === 'name') {
      const g = f.group ?? text.slice(f.start, f.end).toLowerCase();
      if (!nameIndex.has(g)) nameIndex.set(g, nameIndex.size + 1);
    }
  }
  const ordered = [...findings].sort((a, b) => b.start - a.start);
  let out = text;
  let limit = text.length;
  for (const f of ordered) {
    if (f.start < 0 || f.end > limit || f.start >= f.end) continue; // out of range or overlapping
    const placeholder = f.kind === 'name'
      ? `[NAME_${nameIndex.get(f.group ?? text.slice(f.start, f.end).toLowerCase())}]`
      : PLACEHOLDERS[f.kind];
    out = out.slice(0, f.start) + placeholder + out.slice(f.end);
    limit = f.start;
  }
  return out;
}
