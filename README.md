<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="InfraCode">
  </picture>
</p>
<!-- /logo -->

# InfraCode

InfraCode reads a description of infrastructure in YAML or JSON, checks it, shows what would change, and looks for the security mistakes in it. It knows 38 types of resource from AWS, Azure, Google Cloud and Kubernetes.

**It creates nothing in a cloud.** `apply` writes to a local state what a provider would have done. That makes it a safe place to learn how infrastructure as code works, to teach it, and to try a design and its security rules before the real thing is written in Terraform or another tool.

![The web page of InfraCode: on the left a template of a small shop, on the right its score of 0 of 100 and the mistakes, the worst first](screenshot.png)

## Run it

It needs Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/InfraCode.git
cd InfraCode
pip install -e ".[api]"
infracode serve
```

Open `http://localhost:8000`. The page starts with an example that is wrong on purpose. Everything the page does is also a command:

```bash
infracode scan templates/aws/weak.yaml
infracode compliance --config templates/aws/weak.yaml
infracode validate templates/aws/vpc.yaml
infracode plan --config templates/aws/vpc.yaml
infracode apply --config templates/aws/vpc.yaml
infracode plan --config templates/aws/vpc.yaml --var vpc_cidr=10.9.0.0/16
```

The last one shows why a plan is worth reading:

```
Plan for aws-vpc-production

  ± main-vpc            aws_vpc, replace
      cidr_block: 10.0.0.0/16 -> 10.9.0.0/16

0 to create, 0 to update, 1 to replace, 0 to delete, 5 unchanged
Note: main-vpc is deleted and created again, because one of its fields cannot be changed in place
```

| Command | What it does |
|---|---|
| `infracode init NAME` | Starts a project in a new folder |
| `validate FILE` | Finds missing fields, types and references that do not exist, circles, and ranges that are not ranges |
| `plan`, `apply`, `destroy` | Show a change, record it in the state, or empty the state |
| `scan FILE` | Looks for twelve security mistakes, and ends with 1 when one is high or critical |
| `compliance --config FILE` | Compares the template with twelve rules of three frameworks, or with yours, and ends with 1 when one is not met |
| `state list`, `versions`, `rollback N`, `export`, `unlock` | Read the record or go back to an earlier one |
| `history` | Who applied what, and when |
| `vault set NAME`, `get`, `list`, `delete` | Keep secrets out of the template |
| `key` | Prints a new encryption key |

Because `scan` and `compliance` end with 1, a pipeline can stop on them.

## A template

```yaml
name: small-shop
provider: aws

variables:
  environment: {type: string, default: dev}

resources:
  network:
    type: aws_vpc
    cidr_block: 10.0.0.0/16

  orders:
    type: aws_rds_instance
    engine: postgres
    instance_class: db.t3.medium
    allocated_storage: 50
    storage_encrypted: true
    master_password: "${vault.db_password}"
    depends_on: [network]
    tags: {Environment: "${var.environment}"}
```

- `${var.name}` is the value of a variable, given with `--var` or taken from its default.
- `${network.vpc_id}` points to another resource, and makes this one wait for it.
- `${vault.name}` stays a reference in the plan and in the state. So does a variable marked `sensitive: true`.
- `${env.NAME}` is read from the environment, and its value does reach the state.

More examples are in [`templates`](templates), and [`core/modules`](core/modules) has functions that return ready resources to a template built in Python.

## What the scan looks for

| Rule | Mistake | Severity | Asked for by |
|---|---|---|---|
| SEC001 | The bucket is open to the public | Critical | CIS AWS 3.1.4, NIST AC-3, PCI DSS 1.4.4 |
| SEC002 | The bucket does not say how it is encrypted | Medium | NIST SC-28(1), PCI DSS 3.5.1 |
| SEC003 | Every port is open to the internet | Critical | CIS AWS 6.3 and 6.4, NIST SC-7, PCI DSS 1.3.1 |
| SEC004 | SSH or RDP is open to the internet | High | CIS AWS 6.3 and 6.4, NIST AC-17(3), PCI DSS 1.3.1 |
| SEC005 | The database is not encrypted | High | CIS AWS 3.2.1, NIST SC-28(1) |
| SEC006 | The database can be reached from the internet | Critical | CIS AWS 3.2.3, NIST SC-7, PCI DSS 1.4.4 |
| SEC007 | The database stands in one zone | Medium | CIS AWS 3.2.4, NIST CP-10 |
| SEC008 | The cluster is managed from the internet | High | NIST SC-7 |
| SEC009 | A container may run as root | High | CIS Kubernetes 5.2.7, NIST AC-6 |
| SEC010 | The namespace has no network policy | Medium | CIS Kubernetes 5.3.2, NIST SC-7 |
| SEC011 | The storage account accepts HTTP | Medium | NIST SC-8(1), PCI DSS 4.2.1 |
| SEC012 | A password or a key is written in the template | Critical | NIST IA-5(7), PCI DSS 8.6.2 |

The numbers are those of the CIS AWS Foundations Benchmark 7.1, the CIS Kubernetes Benchmark 2.1, NIST SP 800-53 Rev. 5 and PCI DSS 4.0.1. CIS gives its rules new numbers from one version to the next, so look for a rule by its title when you use another.

## Compliance

`infracode compliance` checks four rules from each of the CIS AWS Foundations Benchmark 7.1, NIST SP 800-53 Rev. 5 and PCI DSS 4.0.1. They are the ones a template can answer, and a small part of each framework.

Rules of your own go in a YAML file, and need no code:

```yaml
policies:
  - id: DATABASE-1
    control: The database is encrypted
    severity: HIGH
    resource_types: [aws_rds_instance]
    condition: {field: storage_encrypted, operator: equals, value: true}
    remediation: Set storage_encrypted to true
```

```bash
infracode compliance --config templates/aws/weak.yaml --policy policies/cis_benchmarks.yaml
```

[`policies/cis_benchmarks.yaml`](policies/cis_benchmarks.yaml) has eight of them and explains the operators.

## The state and the secrets

The state, its last 50 versions, the history and the vault are in the folder `.infracode`, readable by your user only. The state is plain JSON until you set a key, and the vault does not open without one:

```bash
export INFRACODE_ENCRYPTION_KEY="$(infracode key)"
```

From then on both are encrypted with AES-256-GCM, so a wrong key or a changed file is noticed. Keep the key somewhere safe, because nothing can be read without it. Keep `.infracode` out of git too; `infracode init` does that for you.

## In a container

```bash
docker compose up
```

The page is at `http://localhost:8000`, and the state stays in a volume.

## Connect it to a real platform

InfraCode comes without a provider that acts. To write one, subclass `BaseProvider` in [`core/providers`](core/providers/__init__.py) with `create`, `update` and `delete`, and hand it over:

```python
engine = InfraEngine(StateManager(), provider_registry={"aws": MyProvider()})
```

The engine then calls it in the right order, and leaves out what depends on something that failed.

## Limits

- The web page and its API have no sign in, so they listen on your machine only. Do not open them to a network.
- The state knows what was applied here. It does not know what exists in a cloud, or what somebody changed there by hand.
- Templates are in a format of their own. It is not Terraform or CloudFormation, and it does not read their files.
- A clean scan means that none of the twelve mistakes is there. It is not a review of the design.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

InfraCode is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When an incident comes from a setting that nobody checked, it becomes a rule here and is tried on the example. Then it enters the chapter, with the wrong setting and the right one side by side. It adds:

- Twelve mistakes in the settings of a cloud, from the open bucket to the password written in the file, each with its reason and its cure (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- An exercise on a small shop that is wrong on purpose, which the reader mends until the scan finds nothing (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- A check that stops a deployment in the pipeline when it finds a serious mistake, with a file to try it on (chapter 9, Application Security and Open Banking)
- Policy as code in a few lines of a file, checked without any programming (chapter 11, Security Architecture in Practice)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة تقرأ وصف البنية التحتية من ملف فتدققه وتعرض ما سيتغير وتكشف أخطاءه الأمنية، ولا تنشئ شيئا في السحابة، لذلك تصلح لمن يتعلم البنية التحتية كشفرة أو يعلمها أو يجرب تصميما قبل تنفيذه.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين تقع حادثة سببها إعداد لم يفحصه أحد، تكتب له قاعدة هنا وتجرب على المثال، ثم يدخل الفصل بالإعداد الخطأ والإعداد الصحيح جنبا إلى جنب.

- فحص يوقف النشر في خط البناء حين يجد خطأ شديدا، ومعه الملف الذي يجرب عليه (الفصل 9، أمن التطبيقات والتطوير الآمن)
- اثنا عشر خطأ في إعداد السحابة، من المخزن المكشوف إلى كلمة المرور المكتوبة في الملف، ولكل منها سببه وعلاجه (الفصل 10، أمن الحوسبة السحابية)
- تمرين على متجر صغير في بنيته أخطاء مقصودة، يصلحها القارئ واحدا بعد آخر حتى لا يجد الفحص شيئا (الفصل 10، أمن الحوسبة السحابية)
- السياسة كشفرة في بضعة أسطر من ملف، تفحص آليا ولا تحتاج إلى برمجة (الفصل 13، المعمارية الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
