# 🛡️ DefSIEM Automated Build Suite (Easy Setup Guide)

Welcome! This tool is a "magic button" that takes the open-source Wazuh security software, completely renames it to **DefSIEM**, and packages it up so you can easily install it on Windows, Ubuntu, or RedHat/Rocky Linux servers.

You don't need to be a software developer to use this. The script does all the heavy lifting for you!

---

## 📖 What exactly does this do?
Normally, modifying a massive software project requires hours of manual coding, downloading specific compilers, and complex setup. This suite automates everything. When you run it, it will:
1. **Download the Source Code:** It grabs the latest code directly from the internet.
2. **Safely Rename Everything:** It carefully changes "Wazuh" to "DefSIEM" across thousands of files without breaking the software.
3. **Build in "Bubbles":** It creates temporary, invisible containers (like mini virtual machines) to build the software. This keeps your main computer perfectly clean.
4. **Create Installers:** It creates the actual `.msi` (for Windows), `.rpm` (for RedHat/Rocky), and `.deb` (for Ubuntu) files you need to install the software.
5. **Run Security Checks:** It scans the newly built software for vulnerabilities to ensure it is safe to use.

---

## 🛠️ Step 1: What You Need Before You Start

You only need **one thing** to run this: a computer or server running **Rocky Linux 8 or 9** (or RedHat/AlmaLinux). 

Open your terminal (command line) on that machine and copy-paste this exact command to install the few basic tools the script needs to run:

```bash
sudo dnf update -y
sudo dnf install -y podman git tar sed util-linux unzip
```
*(Note: You **do not** need to install complex coding tools. The script handles all of that automatically inside its temporary bubbles.)*

---

## ⚙️ Step 2: Configure Your Settings

Inside the folder you downloaded, there is a text file called `build_settings.conf`. You can open this with any text editor (like Notepad, nano, or vim). 

This is your control panel. You only need to change things here if you want to.
* **`VERSION="4.14.8"`** - Change this number if you want to build a newer version in the future.
* **`BRAND_NAME="defsiem"`** - The name of your custom software.
* **`BUILD_WINDOWS_MSI=1`** - The `1` means "Yes, build this". If you don't need a Windows installer, change it to `0` to save time!

---

## 🚀 Step 3: Run the Builder

Once you are ready, open your terminal, go to the folder where you unzipped these files, and run this single command:

```bash
sudo ./defsiem_build.sh
```

**Now, go grab a coffee! ☕** 
Depending on your computer's speed, this process will take anywhere from 10 to 30 minutes. You will see colorful text on the screen telling you exactly what phase it is currently working on. 

---

## 📦 Step 4: Collect Your Installers!

Once the screen says **"[SUCCESS] Tier-0 Build Pipeline Completed Successfully!"**, you are done! 

A new folder called `output` will magically appear. Inside, you will find your ready-to-use installers:

* **Windows:** Look in `output/windows/` for your `.msi` file.
* **Rocky/RedHat:** Look in `output/rpms/` for your `.rpm` files.
* **Ubuntu/Debian:** Look in `output/debs/` for your `.deb` files.
* **Security Reports:** Look in `output/sbom/` for security "nutrition labels" that you can hand to your cybersecurity team.

---

## 🚑 Quick Troubleshooting

* **"I got a Permission Denied error!"**
  Make sure you typed `sudo` before running the script. It needs administrator rights to create the temporary building bubbles.
* **"A build failed in the middle!"**
  Don't panic. If your internet drops or a step fails, just run the command again: `sudo ./defsiem_build.sh`. It has a "resume" feature, meaning it will pick up exactly where it left off!
* **"I want to start entirely from scratch."**
  If you changed your configuration file and want to wipe the slate clean and start over, run: `sudo ./defsiem_build.sh --force-restart`

---

## ☸️ Geo-Distributed HA QA (kind on Podman)

`--target smoke` (with `SMOKE_TESTS=1`) runs an end-to-end Kubernetes test in `lib/qa_tests.sh`:

- One `kind` cluster (`KIND_EXPERIMENTAL_PROVIDER=podman`) with namespaces `defsiem-dc` and `defsiem-dr`.
- DC: 3-node OpenSearch StatefulSet (hot/warm/cold), REST API on NodePort `30920`, Dashboards on NodePort `30561`.
- DR: 3-node OpenSearch StatefulSet behind a headless Service, following DC via Cross-Cluster Replication over mTLS (9300) with transport compression and chunk/bandwidth tuning.
- DefSIEM Manager with a Fluent Bit sidecar (shared `emptyDir`) and a DefSIEM Agent on 1514/tcp.
- `lib/setup_opensearch.sh --role dc|dr` configures ISM (180d hot → warm → cold), the index template, Dashboards saved objects ("DefSIEM Overview"), and CCR.

```bash
sudo SMOKE_TESTS=1 ./defsiem_build.sh --target smoke      # needs manager + EL9 agent RPMs already built
sudo QA_KEEP_CLUSTER=1 SMOKE_TESTS=1 ./defsiem_build.sh --target smoke   # keep the cluster for debugging
```

Requirements: rootful Podman, `kind`, `kubectl`, `jq`, `openssl`, `curl`, and ~8–10 GB RAM. Manifests live in `deploy/k8s/`.
